use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

pub const CHUNK: usize = 16 * 1024;
pub const HEADER: usize = 21;
const WINDOW: u32 = 512;
const BUFFER: usize = 4096;
const MAX_STREAMS: usize = 256;
pub const GRACE: Duration = Duration::from_secs(45);
const RETRY: Duration = Duration::from_secs(1);
const GAP_WAIT: Duration = Duration::from_millis(40);
const RETRY_TICK: Duration = Duration::from_millis(20);

const OPEN: u8 = 0;
const OK: u8 = 1;
const FAIL: u8 = 2;
const DATA: u8 = 3;
const FIN: u8 = 4;
const ACK: u8 = 5;
const RESET: u8 = 6;
const GAP: u8 = 7;
type Id = [u8; 16];

fn frame(kind: u8, id: Id, sequence: u32, payload: &[u8]) -> Bytes {
    let mut bytes = BytesMut::with_capacity(HEADER + payload.len());
    bytes.put_u8(kind);
    bytes.put_slice(&id);
    bytes.put_u32(sequence);
    bytes.put_slice(payload);
    bytes.freeze()
}

pub struct Write {
    pub message: Message,
    pub done: tokio::sync::oneshot::Sender<()>,
    _queued: OwnedSemaphorePermit,
}

pub struct Lane {
    pub family: u8,
    rtt_us: AtomicU64,
    jitter_us: AtomicU64,
    pub tx: mpsc::UnboundedSender<Write>,
    pub close: Notify,
    queue: Arc<Semaphore>,
}

impl Lane {
    pub fn new(family: u8, rtt: Duration, tx: mpsc::UnboundedSender<Write>) -> Self {
        Self {
            family,
            rtt_us: AtomicU64::new(rtt.as_micros() as u64),
            tx,
            jitter_us: AtomicU64::new(0),
            close: Notify::new(),
            queue: Arc::new(Semaphore::new(4 * CHUNK)),
        }
    }

    pub fn rtt(&self) -> Duration {
        Duration::from_micros(self.rtt_us.load(Ordering::Relaxed))
    }

    pub fn observe_rtt(&self, sample: Duration) {
        let previous = self.rtt_us.load(Ordering::Relaxed);
        let sample = sample.as_micros() as u64;
        self.rtt_us
            .store((previous * 3 + sample) / 4, Ordering::Relaxed);
        let jitter = self.jitter_us.load(Ordering::Relaxed);
        self.jitter_us.store(
            (3 * jitter + previous.abs_diff(sample)) / 4,
            Ordering::Relaxed,
        );
    }

    fn stable(&self) -> bool {
        self.jitter_us.load(Ordering::Relaxed) <= 15_000.max(self.rtt().as_micros() as u64 / 5)
    }

    fn buffered(&self) -> usize {
        4 * CHUNK - self.queue.available_permits()
    }

    pub async fn send(&self, message: Message, wait_for_write: bool) -> Result<()> {
        let permit = self
            .queue
            .clone()
            .acquire_many_owned(message.len().max(64) as u32)
            .await?;
        let (done, delivered) = tokio::sync::oneshot::channel();
        self.tx
            .send(Write {
                message,
                done,
                _queued: permit,
            })
            .map_err(|_| anyhow::anyhow!("Lane closed"))?;
        if wait_for_write {
            delivered.await.context("Lane closed before sending")?;
        }
        Ok(())
    }
}

struct Pool {
    lanes: VecDeque<Arc<Lane>>,
    families: [VecDeque<Arc<Lane>>; 2],
    position: usize,
    last_online: Instant,
}

impl Pool {
    fn select(&mut self, data: bool) -> Option<Arc<Lane>> {
        let fastest = self
            .lanes
            .iter()
            .filter(|lane| lane.stable())
            .min_by_key(|lane| lane.rtt())
            .or_else(|| self.lanes.iter().min_by_key(|lane| lane.rtt()))?;
        if !data {
            return Some(fastest.clone());
        }
        let best = fastest.rtt();
        let ceiling = best + (best / 5).clamp(Duration::from_millis(10), Duration::from_millis(30));
        let (index, lane) = self
            .lanes
            .iter()
            .enumerate()
            .cycle()
            .skip(self.position % self.lanes.len())
            .take(self.lanes.len())
            .filter(|(_, lane)| {
                Arc::ptr_eq(lane, fastest) || (lane.stable() && lane.rtt() <= ceiling)
            })
            .min_by_key(|(_, lane)| lane.buffered() / CHUNK)?;
        self.position = index + 1;
        Some(lane.clone())
    }
}

struct Pending {
    bytes: Bytes,
    sent: Instant,
    _credit: OwnedSemaphorePermit,
}

#[derive(Default)]
struct StreamState {
    sent: u32,
    received: u32,
    pending: BTreeMap<u32, Pending>,
    incoming: BTreeMap<u32, (u8, Bytes, Option<OwnedSemaphorePermit>)>,
    open: Option<bool>,
    finished: bool,
    gap: Option<(u32, Instant)>,
    requested: Option<u32>,
}

#[derive(Default)]
struct Stream {
    state: Mutex<StreamState>,
    upload: Notify,
    download: Notify,
    open: Notify,
    reset: Notify,
}

type Streams = (HashMap<Id, Arc<Stream>>, HashMap<Id, (Instant, u32)>);

pub struct Session {
    pool: Mutex<Pool>,
    ready: Notify,
    streams: Mutex<Streams>,
    credit: Arc<Semaphore>,
    reorder: Arc<Semaphore>,
}

impl Session {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            pool: Mutex::new(Pool {
                lanes: VecDeque::new(),
                families: Default::default(),
                position: 0,
                last_online: Instant::now(),
            }),
            ready: Notify::new(),
            streams: Mutex::new((HashMap::new(), HashMap::new())),
            credit: Arc::new(Semaphore::new(BUFFER)),
            reorder: Arc::new(Semaphore::new(BUFFER)),
        })
    }

    pub fn add(&self, lane: Arc<Lane>) {
        let mut pool = self.pool.lock().unwrap();
        if matches!(lane.family, 4 | 6) {
            pool.families[usize::from(lane.family == 6)].push_back(lane.clone());
        }
        pool.lanes.push_back(lane);
        self.ready.notify_waiters();
    }

    pub fn remove(&self, lane: &Arc<Lane>) {
        let mut pool = self.pool.lock().unwrap();
        let old_len = pool.lanes.len();
        pool.lanes.retain(|entry| !Arc::ptr_eq(entry, lane));
        if matches!(lane.family, 4 | 6) {
            pool.families[usize::from(lane.family == 6)].retain(|entry| !Arc::ptr_eq(entry, lane));
        }
        if old_len != 0 && pool.lanes.is_empty() {
            pool.last_online = Instant::now();
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let pool = self.pool.lock().unwrap();
        (
            pool.lanes.len(),
            pool.families[0].len(),
            pool.families[1].len(),
        )
    }

    pub fn slowest(&self) -> Option<Arc<Lane>> {
        self.pool
            .lock()
            .unwrap()
            .lanes
            .iter()
            .max_by_key(|lane| lane.rtt())
            .cloned()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.send_frame(data, false).await
    }

    async fn send_frame(&self, data: Bytes, urgent: bool) -> Result<()> {
        let deadline = tokio::time::Instant::now() + GRACE;
        loop {
            let ready = self.ready.notified();
            let is_payload = data[0] == DATA;
            let lane = self.pool.lock().unwrap().select(is_payload && !urgent);
            if let Some(lane) = lane {
                // DATA stays in the retransmission window until acknowledged by the peer.
                if lane
                    .send(Message::Binary(data.clone()), !is_payload)
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
                self.remove(&lane);
                lane.close.notify_one();
            } else {
                tokio::time::timeout_at(deadline, ready).await?;
            }
        }
    }

    pub fn receive(self: &Arc<Self>, message: Bytes) -> Result<()> {
        if message.len() < HEADER {
            bail!("Truncated Bond frame");
        }
        let kind = message[0];
        let id = message[1..17].try_into().unwrap();
        let sequence = u32::from_be_bytes(message[17..21].try_into().unwrap());
        let (stream, retired) = {
            let streams = self.streams.lock().unwrap();
            (streams.0.get(&id).cloned(), streams.1.get(&id).copied())
        };
        let mut repeat = None;
        if let Some(stream) = stream {
            let mut state = stream.state.lock().unwrap();
            match kind {
                ACK if sequence <= state.sent => {
                    while state
                        .pending
                        .first_key_value()
                        .is_some_and(|(&first, _)| first < sequence)
                    {
                        state.pending.pop_first();
                    }
                    stream.upload.notify_one();
                }
                GAP if state
                    .pending
                    .first_key_value()
                    .is_some_and(|(&head, _)| head == sequence) =>
                {
                    state.requested = Some(sequence);
                }
                DATA | FIN if sequence < state.received => repeat = Some(state.received),
                DATA | FIN
                    if !state.finished
                        && sequence - state.received < WINDOW
                        && !state.incoming.contains_key(&sequence) =>
                {
                    let permit = if sequence == state.received {
                        None
                    } else {
                        match self.reorder.clone().try_acquire_owned() {
                            Ok(permit) => Some(permit),
                            Err(_) => return Ok(()),
                        }
                    };
                    state
                        .incoming
                        .insert(sequence, (kind, message.slice(HEADER..), permit));
                    stream.download.notify_one();
                }
                OK | FAIL => {
                    state.open = Some(kind == OK);
                    stream.open.notify_one();
                }
                RESET => {
                    stream.reset.notify_one();
                }
                _ => {}
            }
        } else if matches!(kind, DATA | FIN) {
            repeat = retired.map(|(_, received)| received);
        }
        if let Some(sequence) = repeat {
            let session = self.clone();
            tokio::spawn(async move {
                let _ = session.send(frame(ACK, id, sequence, &[])).await;
            });
        }
        Ok(())
    }

    async fn upload<R: AsyncReadExt + Unpin>(
        &self,
        id: Id,
        stream: &Stream,
        mut reader: R,
    ) -> Result<()> {
        loop {
            while stream.state.lock().unwrap().pending.len() >= WINDOW as usize {
                stream.upload.notified().await;
            }
            let mut storage = [0; CHUNK];
            let size = reader.read(&mut storage).await?;
            let credit = self.credit.clone().acquire_owned().await?;
            let bytes = {
                let mut state = stream.state.lock().unwrap();
                let sequence = state.sent;
                state.sent += 1;
                let bytes = frame(
                    if size == 0 { FIN } else { DATA },
                    id,
                    sequence,
                    &storage[..size],
                );
                state.pending.insert(
                    sequence,
                    Pending {
                        bytes: bytes.clone(),
                        sent: Instant::now(),
                        _credit: credit,
                    },
                );
                bytes
            };
            self.send(bytes).await?;
            if size == 0 {
                return Ok(());
            }
        }
    }

    async fn download<W: AsyncWriteExt + Unpin>(
        &self,
        id: Id,
        stream: &Stream,
        mut writer: W,
    ) -> Result<()> {
        loop {
            stream.download.notified().await;
            let mut finished = false;
            loop {
                let next = {
                    let state = stream.state.lock().unwrap();
                    state
                        .incoming
                        .get(&state.received)
                        .map(|(kind, data, _)| (*kind, data.clone()))
                };
                let Some((kind, payload)) = next else {
                    break;
                };
                if kind == FIN {
                    writer.shutdown().await?;
                    finished = true;
                } else {
                    writer.write_all(&payload).await?;
                }
                let mut state = stream.state.lock().unwrap();
                let sequence = state.received;
                state.incoming.remove(&sequence);
                state.received += 1;
                state.finished = finished;
                if finished {
                    break;
                }
            }
            let received = stream.state.lock().unwrap().received;
            self.send(frame(ACK, id, received, &[])).await?;
            if finished {
                return Ok(());
            }
        }
    }

    pub async fn forward(self: Arc<Self>, mut socket: TcpStream) -> Result<()> {
        let destination = ("127.0.0.1", 8880u16);
        if self.counts().0 == 0 {
            return Ok(());
        }
        let id = *Uuid::new_v4().as_bytes();
        let stream = Arc::new(Stream::default());
        let request = serde_json::to_vec(&destination)?;
        let admitted = {
            let mut streams = self.streams.lock().unwrap();
            if streams.0.len() >= MAX_STREAMS {
                false
            } else {
                streams.0.insert(id, stream.clone());
                true
            }
        };
        if !admitted {
            bail!("Stream capacity reached");
        }
        let operation = async {
            let ready = timeout(Duration::from_secs(15), async {
                loop {
                    let open = stream.state.lock().unwrap().open;
                    if let Some(ready) = open {
                        return Ok::<_, anyhow::Error>(ready);
                    }
                    self.send(frame(OPEN, id, 0, &request)).await?;
                    let _ = timeout(RETRY, stream.open.notified()).await;
                }
            })
            .await??;

            if ready {
                let (reader, writer) = socket.split();
                tokio::try_join!(
                    self.upload(id, &stream, reader),
                    self.download(id, &stream, writer)
                )?;
                timeout(GRACE, async {
                    while !stream.state.lock().unwrap().pending.is_empty() {
                        sleep(Duration::from_millis(50)).await;
                    }
                })
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let result = tokio::select! {
            result = operation => result,
            _ = stream.reset.notified() => Ok(()),
        };
        let received = stream.state.lock().unwrap().received;
        {
            let mut streams = self.streams.lock().unwrap();
            streams.0.remove(&id);
            streams.1.insert(id, (Instant::now(), received));
        }
        if result.is_err() && self.counts().0 != 0 {
            let _ = self.send(frame(RESET, id, 0, &[])).await;
        }
        result
    }

    pub async fn maintain(self: Arc<Self>) {
        loop {
            sleep(RETRY_TICK).await;
            let now = Instant::now();
            let streams: Vec<_> = {
                let mut streams = self.streams.lock().unwrap();
                streams
                    .1
                    .retain(|_, (retired, _)| now.duration_since(*retired) < 2 * GRACE);
                streams
                    .0
                    .iter()
                    .map(|(&id, stream)| (id, stream.clone()))
                    .collect()
            };
            let (online, last) = {
                let pool = self.pool.lock().unwrap();
                (!pool.lanes.is_empty(), pool.last_online)
            };
            if !online {
                if now.duration_since(last) > GRACE {
                    for (_, stream) in streams {
                        stream.reset.notify_one();
                    }
                }
                continue;
            }
            for (id, stream) in streams {
                let (gap, expired) = {
                    let mut state = stream.state.lock().unwrap();
                    let received = state.received;
                    let mut gap = None;
                    if state
                        .incoming
                        .first_key_value()
                        .is_some_and(|(&first, _)| first > received)
                    {
                        match state.gap {
                            Some((sequence, since)) if sequence == received => {
                                if now.duration_since(since) >= GAP_WAIT {
                                    gap = Some(received);
                                    state.gap = Some((received, now));
                                }
                            }
                            _ => state.gap = Some((received, now)),
                        }
                    } else {
                        state.gap = None;
                    }
                    let request = state.requested.take();
                    let mut expired: Vec<_> = state
                        .pending
                        .iter()
                        .filter_map(|(&sequence, pending)| {
                            let urgent = request == Some(sequence);
                            let age = now.duration_since(pending.sent);
                            if age < if urgent { GAP_WAIT } else { RETRY } {
                                return None;
                            }
                            Some((sequence, pending.bytes.clone(), urgent))
                        })
                        .take(16)
                        .collect();
                    for (sequence, _, _) in &mut expired {
                        if let Some(pending) = state.pending.get_mut(sequence) {
                            pending.sent = now;
                        }
                    }
                    (gap, expired)
                };
                if let Some(sequence) = gap {
                    let _ = self.send(frame(GAP, id, sequence, &[])).await;
                }
                for (sequence, bytes, urgent) in expired {
                    let still_pending =
                        stream.state.lock().unwrap().pending.contains_key(&sequence);
                    if still_pending {
                        let _ = self.send_frame(bytes, urgent).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_across_close_paths_and_skips_a_slow_one() {
        let session = Session::new();
        let (v4_tx, _v4_rx) = mpsc::unbounded_channel();
        let (v6_tx, _v6_rx) = mpsc::unbounded_channel();
        let v4 = Arc::new(Lane::new(4, Duration::from_millis(20), v4_tx));
        let v6 = Arc::new(Lane::new(6, Duration::from_millis(30), v6_tx));
        session.add(v4.clone());
        session.add(v6.clone());
        let (slow_tx, _slow_rx) = mpsc::unbounded_channel();
        let slow = Arc::new(Lane::new(4, Duration::from_millis(400), slow_tx));
        session.add(slow);

        let mut pool = session.pool.lock().unwrap();
        for expected in [&v4, &v6, &v4, &v6] {
            assert!(Arc::ptr_eq(&pool.select(true).unwrap(), expected));
        }
    }
}
