mod bond;

use std::{
    collections::{HashMap, HashSet},
    env, fs,
    fs::File,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::{SinkExt, StreamExt};
use native_tls::{Certificate, TlsConnector};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    process::{Child, Command},
    sync::{mpsc, Mutex},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig, Message},
    Connector, MaybeTlsStream, WebSocketStream,
};
use url::Url;
use uuid::Uuid;

use bond::{Lane, Session, CHUNK, HEADER};

const WRITE_TIMEOUT: Duration = Duration::from_secs(6);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
// 96-byte Ping + Pong and WebSocket headers cost ~8.64 GB/day at 500 paths.
const KEEPALIVE_PAYLOAD: usize = 96;
const PEER_REFRESH: Duration = Duration::from_secs(5);
const REFILL_INTERVAL: Duration = Duration::from_millis(200);
const PROBE_COOLDOWN: Duration = Duration::from_secs(20);

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    Client(Client),
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Warp {
    Masque,
    Wireguard,
}

impl Warp {
    fn name(self) -> &'static str {
        match self {
            Self::Masque => "masque",
            Self::Wireguard => "wireguard",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Transport {
    H2,
    H3,
}

#[derive(clap::Args)]
struct Client {
    #[arg(long)]
    url: Url,
    #[arg(long, default_value_t = 1080)]
    socks_port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    listen_ip: IpAddr,
    #[arg(long)]
    endpoints: Option<PathBuf>,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    aether_bin: Option<PathBuf>,
    #[arg(long)]
    aether_state: Option<PathBuf>,
    #[arg(long, default_value = "masque")]
    aether_mode: Warp,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    aether_port: Option<u16>,
    #[arg(long, default_value = "h2")]
    aether_transport: Transport,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=50))]
    probe_rate: u16,
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=30))]
    max_paths: u16,
}

struct Runtime {
    args: Client,
    host: String,
    port: u16,
    token: String,
    instance: String,
    tls: TlsConnector,
    session: Arc<Session>,
    select: Mutex<()>,
}

fn secret() -> Result<String> {
    let mut secret = env::var("BOND_TOKEN").unwrap_or_default();
    if secret.is_empty() {
        if let Some(directory) = env::var_os("CREDENTIALS_DIRECTORY") {
            secret = fs::read_to_string(Path::new(&directory).join("bond-token"))?
                .trim()
                .to_owned();
        }
    }
    if secret.len() < 32
        || !secret
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        bail!("Set BOND_TOKEN to a random URL-safe token of at least 32 characters.");
    }
    Ok(secret)
}

fn tls_connector(file: Option<&Path>) -> Result<TlsConnector> {
    let mut tls = TlsConnector::builder();
    if let Some(file) = file {
        tls.disable_built_in_roots(true);
        let pem = fs::read_to_string(file)?;
        let mut count = 0;
        for entry in pem.split_inclusive("-----END CERTIFICATE-----") {
            if let Some((_, certificate)) = entry.split_once("-----BEGIN CERTIFICATE-----") {
                tls.add_root_certificate(Certificate::from_pem(
                    format!("-----BEGIN CERTIFICATE-----{certificate}\n").as_bytes(),
                )?);
                count += 1;
            }
        }
        if count == 0 {
            bail!("No CA certificates in {}", file.display());
        }
    }
    Ok(tls.build()?)
}

fn public_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && matches!(c, 0 | 2))
                && !(a == 198 && matches!(b, 18 | 19) || a == 198 && b == 51 && c == 100)
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let parts = ip.segments();
            parts[0] & 0xe000 == 0x2000 && !(parts[0] == 0x2001 && parts[1] == 0x0db8)
        }
    }
}

async fn aether_socks(port: u16, host: &str, target_port: u16) -> Result<TcpStream> {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    if method != [5, 0] {
        bail!("Aether SOCKS negotiation failed");
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let length = u8::try_from(host.len())?;
            if length == 0 {
                bail!("Empty gateway hostname");
            }
            request.extend_from_slice(&[3, length]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    socket.write_all(&request).await?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).await?;
    if reply[0] != 5 || reply[1] != 0 {
        bail!("Aether could not reach gateway (SOCKS status {})", reply[1]);
    }
    let size = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(socket.read_u8().await?),
        _ => bail!("Invalid Aether SOCKS address type"),
    };
    socket.read_exact(&mut vec![0; size + 2]).await?;
    Ok(socket)
}

async fn dial(runtime: &Runtime, peer: IpAddr) -> Result<(TcpStream, Option<Child>)> {
    let args = &runtime.args;
    let Some(binary) = &args.aether_bin else {
        let socket = timeout(
            Duration::from_secs(10),
            TcpStream::connect((peer, runtime.port)),
        )
        .await
        .context("Timed out connecting to the gateway")??;
        return Ok((socket, None));
    };
    if !public_peer(peer) {
        bail!("A WARP peer must be a public address");
    }
    let mode = args.aether_mode;
    let port = args
        .aether_port
        .unwrap_or(if mode == Warp::Masque { 443 } else { 2408 });
    let home = args
        .aether_state
        .as_deref()
        .context("Missing Aether state directory")?;
    let key = match peer {
        IpAddr::V4(ip) => format!("{:08x}", u32::from(ip)),
        IpAddr::V6(ip) => format!("{:032x}", u128::from(ip)),
    };
    let state = home.join(mode.name()).join(key);
    fs::create_dir_all(&state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
    }
    let log_file = state.join("core.log");
    let log = File::create(&log_file)?;
    let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let local_port = socket.local_addr()?.port();
    drop(socket);
    let mut command = Command::new(binary);
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("AETHER_")
        {
            command.env_remove(key);
        }
    }
    match mode {
        Warp::Wireguard => {
            command.arg("--wg");
        }
        Warp::Masque => {
            let transport = match args.aether_transport {
                Transport::H2 => "--h2",
                Transport::H3 => "--h3",
            };
            command.args(["--masque", transport]);
        }
    }
    let mut child = command
        .arg("--peer")
        .arg(SocketAddr::new(peer, port).to_string())
        .args([
            "--ip",
            if peer.is_ipv4() { "v4" } else { "v6" },
            "--no-quick-reconnect",
            "--config",
        ])
        .arg(state.join("identity.toml"))
        .current_dir(&state)
        .env("HOME", home)
        .env("AETHER_SOCKS", format!("127.0.0.1:{local_port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .kill_on_drop(true)
        .spawn()?;
    let result = timeout(Duration::from_secs(45), async {
        loop {
            if child.try_wait()?.is_some() {
                bail!("Aether stopped before becoming ready");
            }
            match aether_socks(local_port, &runtime.host, runtime.port).await {
                Ok(socket) => return Ok(socket),
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) =>
                {
                    sleep(Duration::from_millis(200)).await
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .context("Timed out opening the gateway through Aether SOCKS")?;
    Ok((
        result.with_context(|| format!("See {}", log_file.display()))?,
        Some(child),
    ))
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn expect_text(ws: &mut Ws, expected: &str) -> Result<()> {
    timeout(Duration::from_secs(6), async {
        loop {
            match ws.next().await.transpose()? {
                Some(Message::Text(text)) if text.as_str() == expected => return Ok(()),
                Some(Message::Ping(_)) => ws.flush().await?,
                _ => bail!("Unexpected Neom handshake response"),
            }
        }
    })
    .await?
}

struct Admission(Arc<Session>, Arc<Lane>);

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.remove(&self.1);
    }
}

async fn connect_lane(
    runtime: &Runtime,
    peer: IpAddr,
    checking: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let (socket, _aether) = dial(runtime, peer).await?;
    socket.set_nodelay(true)?;
    let family = if runtime.args.aether_bin.is_some() && runtime.args.aether_mode == Warp::Masque {
        if peer.is_ipv4() {
            4
        } else {
            6
        }
    } else {
        0
    };
    let mut request = runtime.args.url.as_str().into_client_request()?;
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", runtime.token).parse()?,
    );
    request
        .headers_mut()
        .insert("x-bond-session", runtime.instance.parse()?);
    if family != 0 {
        request
            .headers_mut()
            .insert("x-bond-path-family", family.to_string().parse()?);
    }
    let config = WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .write_buffer_size(0)
        .max_message_size(Some(CHUNK + HEADER))
        .max_frame_size(Some(CHUNK + HEADER));
    let (mut ws, _) = timeout(
        Duration::from_secs(6),
        client_async_tls_with_config(
            request,
            socket,
            Some(config),
            Some(Connector::NativeTls(runtime.tls.clone())),
        ),
    )
    .await??;
    expect_text(&mut ws, "ready").await?;
    let start = Instant::now();
    timeout(
        WRITE_TIMEOUT,
        ws.send(Message::Ping(Bytes::from_static(b"bond"))),
    )
    .await
    .context("Timed out sending handshake ping")??;
    timeout(Duration::from_secs(5), async {
        while let Some(message) = ws.next().await {
            if matches!(message?, Message::Pong(data) if data.as_ref() == b"bond") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        bail!("Path closed before ping response");
    })
    .await??;
    let rtt = start.elapsed();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let lane = Arc::new(Lane::new(family, rtt, tx));
    {
        let _selection = runtime.select.lock().await;
        let replaced = if runtime.session.counts().0 >= usize::from(runtime.args.max_paths) {
            let Some(slowest) = runtime.session.slowest() else {
                return Ok(());
            };
            let current = slowest.rtt();
            if rtt + Duration::from_millis(5) >= current || rtt >= current.mul_f64(0.85) {
                return Ok(());
            }
            Some(slowest)
        } else {
            None
        };
        timeout(WRITE_TIMEOUT, ws.send(Message::Text("join".into())))
            .await
            .context("Timed out joining the gateway")??;
        expect_text(&mut ws, "joined").await?;
        if let Some(old) = replaced {
            runtime.session.remove(&old);
            old.close.notify_one();
            println!(
                "Path replaced RTT={}ms with {}ms",
                old.rtt().as_millis(),
                rtt.as_millis()
            );
        }
        runtime.session.add(lane.clone());
    }
    drop(checking);
    let admission = Admission(runtime.session.clone(), lane.clone());
    let transport = runtime
        .args
        .aether_bin
        .as_ref()
        .map(|_| format!("WARP/{}", runtime.args.aether_mode.name()))
        .unwrap_or_else(|| "direct".to_owned());
    let (active, v4, v6) = runtime.session.counts();
    println!(
        "Path online {peer} RTT={}ms active={active} ipv4={v4} ipv6={v6} transport={transport}",
        rtt.as_millis()
    );
    let (mut writer, mut reader) = ws.split();
    let writes = async {
        while let Some(write) = rx.recv().await {
            timeout(WRITE_TIMEOUT, writer.send(write.message))
                .await
                .context("Bond path write timed out")??;
            let _ = write.done.send(());
        }
        Ok::<_, anyhow::Error>(())
    };
    let reads = async {
        // Spread the first heartbeat out when many paths connect together.
        let phase = f64::from(Uuid::new_v4().as_bytes()[0]) / 256.0;
        let mut next = tokio::time::Instant::now() + KEEPALIVE_INTERVAL.mul_f64(phase);
        let mut ping: Option<(Bytes, tokio::time::Instant)> = None;
        loop {
            let deadline = ping
                .as_ref()
                .map_or(next, |(_, sent)| *sent + Duration::from_secs(6));
            tokio::select! {
                message = reader.next() => match message {
                    Some(Ok(Message::Binary(data))) => runtime.session.receive(data)?,
                    Some(Ok(Message::Ping(_))) => {
                        // Tungstenite queues a pong and flushes it on the next reader poll.
                    }
                    Some(Ok(Message::Pong(data))) => {
                        if let Some((expected, sent)) = ping.as_ref() {
                            if *expected == data {
                                lane.observe_rtt(sent.elapsed());
                                ping = None;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Ok(_)) => bail!("Expected a binary Bond frame"),
                    Some(Err(error)) => return Err(error.into()),
                },
                _ = tokio::time::sleep_until(deadline) => {
                    if ping.is_some() { bail!("Bond keepalive timed out"); }
                    // A padded control frame exercises the existing TLS/MASQUE path without
                    // opening an origin stream or competing for the Bond data window.
                    let mut payload = [0; KEEPALIVE_PAYLOAD];
                    let nonce = Uuid::new_v4();
                    payload[..nonce.as_bytes().len()].copy_from_slice(nonce.as_bytes());
                    let data = Bytes::copy_from_slice(&payload);
                    next = tokio::time::Instant::now() + KEEPALIVE_INTERVAL;
                    timeout(WRITE_TIMEOUT, lane.send(Message::Ping(data.clone()), true))
                        .await.context("Bond keepalive write timed out")??;
                    ping = Some((data, tokio::time::Instant::now()));
                }
            }
        }
    };
    let result = tokio::select! {
        result = writes => result,
        result = reads => result,
        _ = lane.close.notified() => Ok(()),
    };
    drop(admission);
    let (active, v4, v6) = runtime.session.counts();
    println!("Path offline {peer} active={active} ipv4={v4} ipv6={v6}");
    result
}

async fn candidates(runtime: &Runtime) -> Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    if let Some(path) = &runtime.args.endpoints {
        let content = fs::read_to_string(path)?;
        let mut seen = HashSet::new();
        for line in content.lines() {
            let raw = line.split('#').next().unwrap_or("").trim();
            if raw.is_empty() {
                continue;
            }
            let ip = raw.parse()?;
            if seen.insert(ip) {
                addresses.push(ip);
            }
            if addresses.len() >= 10_000 {
                break;
            }
        }
    }
    if addresses.is_empty() {
        if runtime.args.aether_bin.is_some() {
            bail!("WARP requires a non-empty Cloudflare peer list");
        }
        let mut seen = HashSet::new();
        addresses.extend(
            lookup_host((runtime.host.as_str(), runtime.port))
                .await?
                .map(|endpoint| endpoint.ip())
                .filter(|ip| seen.insert(*ip)),
        );
    }
    if runtime.args.aether_bin.is_some() && runtime.args.aether_mode == Warp::Masque {
        let mut v4 = addresses.iter().copied().filter(IpAddr::is_ipv4);
        let mut v6 = addresses.iter().copied().filter(IpAddr::is_ipv6);
        let mut ordered = Vec::with_capacity(addresses.len());
        while ordered.len() < addresses.len() {
            ordered.extend(v4.next());
            ordered.extend(v6.next());
        }
        Ok(ordered)
    } else {
        Ok(addresses)
    }
}

async fn discover(runtime: Arc<Runtime>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(8));
    let mut probes: HashMap<IpAddr, JoinHandle<()>> = HashMap::new();
    let mut last_probe: HashMap<IpAddr, Instant> = HashMap::new();
    let mut addresses = Vec::new();
    let mut cursor = 0;
    let mut refresh = Instant::now();
    let max_paths = usize::from(runtime.args.max_paths);
    let probe_interval = Duration::from_secs_f64(1.0 / f64::from(runtime.args.probe_rate));

    loop {
        let now = Instant::now();
        if now >= refresh {
            refresh = now + PEER_REFRESH;
            match candidates(&runtime).await {
                Ok(updated) => {
                    let current: HashSet<_> = updated.iter().copied().collect();
                    probes.retain(|ip, probe| {
                        if !current.contains(ip) {
                            probe.abort();
                            return false;
                        }
                        !probe.is_finished()
                    });
                    last_probe.retain(|ip, _| current.contains(ip));
                    addresses = updated;
                }
                Err(error) => eprintln!("Endpoint list unavailable: {error:#}"),
            }
        }

        let full = runtime.session.counts().0 >= max_paths;
        let Ok(checking) = slots.clone().try_acquire_owned() else {
            sleep(probe_interval).await;
            continue;
        };
        probes.retain(|_, probe| !probe.is_finished());

        // Skipping online peers costs no probe interval. Rotate across the list
        // so failed peers near the beginning cannot starve the remaining peers.
        let now = Instant::now();
        let next = (0..addresses.len()).find_map(|_| {
            let index = cursor % addresses.len();
            cursor = index + 1;
            let peer = addresses[index];
            if probes.contains_key(&peer)
                || last_probe
                    .get(&peer)
                    .is_some_and(|last| now.duration_since(*last) < PROBE_COOLDOWN)
            {
                return None;
            }
            Some(peer)
        });
        let Some(peer) = next else {
            drop(checking);
            sleep(REFILL_INTERVAL).await;
            continue;
        };

        last_probe.insert(peer, now);
        let runtime = runtime.clone();
        probes.insert(
            peer,
            tokio::spawn(async move {
                if let Err(error) = connect_lane(&runtime, peer, checking).await {
                    eprintln!("Path check failed {peer}: {error:#}");
                }
            }),
        );
        sleep(if full {
            Duration::from_secs(2)
        } else {
            probe_interval
        })
        .await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Mode::Client(mut args) = Cli::parse().mode;
    if args.url.scheme() != "wss"
        || !args.url.username().is_empty()
        || args.url.password().is_some()
    {
        bail!("A wss:// URL with a matching TLS certificate is required.");
    }
    let host = match args.url.host().context("A gateway hostname is required")? {
        url::Host::Domain(domain) => domain.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    if let Some(binary) = &args.aether_bin {
        args.aether_bin = Some(fs::canonicalize(binary)?);
        if args.endpoints.is_none() {
            bail!("WARP requires --endpoints");
        }
        let state = args
            .aether_state
            .as_deref()
            .context("WARP requires --aether-state")?;
        fs::create_dir_all(state)?;
        args.aether_state = Some(fs::canonicalize(state)?);
    }
    let socks = TcpListener::bind((args.listen_ip, args.socks_port)).await?;
    let runtime = Arc::new(Runtime {
        port: args.url.port().unwrap_or(443),
        host,
        token: secret()?,
        instance: Uuid::new_v4().simple().to_string(),
        tls: tls_connector(args.ca_file.as_deref())?,
        args,
        session: Session::new(),
        select: Mutex::new(()),
    });
    println!("Neom listening on {}", socks.local_addr()?);
    tokio::spawn(runtime.session.clone().maintain());
    tokio::spawn(discover(runtime.clone()));
    loop {
        tokio::select! {
            result = socks.accept() => {
                let (socket, _) = result?;
                let session = runtime.session.clone();
                tokio::spawn(async move { let _ = session.forward(socket).await; });
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}
