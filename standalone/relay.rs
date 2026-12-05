use std::{
    env, fs, io::{self, ErrorKind}, net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex}, thread, time::{Duration, Instant},
};

const CONNECT: Duration = Duration::from_secs(2);
const IDLE: Duration = Duration::from_secs(600);

fn origins(text: &str) -> io::Result<Vec<SocketAddr>> {
    let mut list = Vec::new();
    for line in text.lines() {
        let value = line.split('#').next().unwrap().trim();
        if value.is_empty() { continue; }
        let ip: IpAddr = value.parse().map_err(|_| io::Error::new(ErrorKind::InvalidInput, "expected one literal origin IP per line"))?;
        let addr = SocketAddr::new(ip, 8880);
        if !list.contains(&addr) { list.push(addr); }
    }
    if list.is_empty() || list.len() > 100 {
        return Err(io::Error::new(ErrorKind::InvalidInput, "provide 1 to 100 unique origin IPs"));
    }
    Ok(list)
}

type Pool = Arc<Mutex<Vec<(SocketAddr, Option<Duration>)>>>;

fn probe(pool: Pool, addresses: Vec<SocketAddr>) {
    loop {
        for addr in &addresses {
            let start = Instant::now();
            let latency = TcpStream::connect_timeout(addr, CONNECT).ok().map(|_| start.elapsed());
            if let Some(entry) = pool.lock().unwrap().iter_mut().find(|e| e.0 == *addr) {
                entry.1 = latency;
            }
            thread::sleep(Duration::from_millis(200).saturating_sub(start.elapsed()));
        }
        thread::sleep(Duration::from_secs(5));
    }
}

fn relay(mut incoming: TcpStream, pool: Pool) -> io::Result<()> {
    let mut candidates = pool.lock().unwrap().clone();
    candidates.sort_by_key(|(_, latency)| (latency.is_none(), *latency));
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut origin = None;
    for (addr, _) in candidates {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { break; }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, CONNECT.min(left)) {
            origin = Some(stream);
            break;
        }
    }
    let mut origin = origin.ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "origin unavailable"))?;
    for socket in [&incoming, &origin] {
        socket.set_read_timeout(Some(IDLE))?;
        socket.set_write_timeout(Some(IDLE))?;
        socket.set_nodelay(true)?;
    }
    let mut reader = incoming.try_clone()?;
    let mut writer = origin.try_clone()?;
    let uplink = thread::Builder::new().spawn(move || {
        let copied = io::copy(&mut reader, &mut writer);
        let _ = writer.shutdown(if copied.is_ok() { Shutdown::Write } else { Shutdown::Both });
        copied
    })?;
    let down = io::copy(&mut origin, &mut incoming);
    let _ = incoming.shutdown(if down.is_ok() { Shutdown::Write } else { Shutdown::Both });
    let up = uplink.join().map_err(|_| io::Error::other("upload worker failed"))??;
    eprintln!("closed up_bytes={up} return_bytes={}", down?);
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 2 { return Err(io::Error::new(ErrorKind::InvalidInput, "usage: split-relay LISTEN:PORT ORIGINS_FILE")); }
    let addresses = origins(&fs::read_to_string(&args[1])?)?;
    let listener = TcpListener::bind(&args[0])?;
    let pool: Pool = Arc::new(Mutex::new(addresses.iter().map(|a| (*a, None)).collect()));
    let health = pool.clone();
    thread::spawn(move || probe(health, addresses));
    let active = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let incoming = match connection { Ok(s) => s, Err(e) => { eprintln!("{e}"); thread::sleep(Duration::from_millis(100)); continue; } };
        if active.load(Ordering::Relaxed) >= 128 { continue; }
        active.fetch_add(1, Ordering::Relaxed);
        let sessions = active.clone();
        let routes = pool.clone();
        if let Err(e) = thread::Builder::new().spawn(move || {
            if let Err(e) = relay(incoming, routes) { eprintln!("{e}"); }
            sessions.fetch_sub(1, Ordering::Relaxed);
        }) {
            active.fetch_sub(1, Ordering::Relaxed);
            eprintln!("{e}");
        }
    }
    Ok(())
}

#[test]
fn candidate_validation() {
    assert_eq!(origins("# test\n::1\n::1\n").unwrap().len(), 1);
    assert!(origins("").is_err());
    assert!(origins("invalid").is_err());
    let list = (1..=100).map(|i| format!("192.0.2.{i}")).collect::<Vec<_>>().join("\n");
    assert_eq!(origins(&list).unwrap().len(), 100);
    assert!(origins(&(list + "\n192.0.2.101")).is_err());
}
