use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose, Engine};
use clap::{Parser, ValueEnum};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as PortReservation},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    signal::unix::{signal, SignalKind},
    sync::watch,
    task::JoinSet,
    time::{interval, sleep, timeout, Instant, MissedTickBehavior},
};
use url::Url;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Family {
    Auto,
    #[value(name = "4")]
    V4,
    #[value(name = "6")]
    V6,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Transport {
    Auto,
    H3,
    H2,
}

impl Transport {
    fn initial(self) -> &'static str {
        match self {
            Self::Auto | Self::H3 => "--h3",
            Self::H2 => "--h2",
        }
    }

    fn next(self, current: &'static str) -> &'static str {
        match (self, current) {
            (Self::Auto, "--h3") => "--h2",
            (Self::Auto, _) => "--h3",
            _ => current,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Local SOCKS5 over Xray and existing Aether MASQUE paths"
)]
struct Args {
    /// Xray outbound or full export, or a file containing one ss:// URI.
    config: PathBuf,
    #[arg(long)]
    tag: Option<String>,
    /// Existing list of Aether peer IPs, one address per line.
    #[arg(long, default_value = "/opt/ily-masque-upload/peers")]
    peers: PathBuf,
    #[arg(long, default_value = "/opt/ily-masque-upload/aether")]
    aether: PathBuf,
    #[arg(long, default_value = "xray")]
    xray: PathBuf,
    #[arg(long, default_value = "sing-box")]
    sing_box: PathBuf,
    #[arg(long, default_value = "/var/lib/cp-masque")]
    state: PathBuf,
    #[arg(long, default_value = "127.0.0.1:10990")]
    listen: SocketAddr,
    /// Optional username. Required for a listener outside loopback.
    #[arg(long, requires = "password_file")]
    username: Option<String>,
    #[arg(long, requires = "username")]
    password_file: Option<PathBuf>,
    #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
    peer_port: u16,
    /// Maximum concurrent candidate peers per family.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=30))]
    paths: u8,
    #[arg(long, value_enum, default_value = "auto")]
    family: Family,
    /// Try H3 first and switch to H2 if it stays unavailable.
    #[arg(long, value_enum, default_value = "auto")]
    transport: Transport,
    /// Also let Aether discover a gateway for each enabled IP family.
    #[arg(long)]
    discover: bool,
    #[arg(long, default_value = "https://example.com/")]
    check_url: Url,
    /// Parse the input and report peer counts without dialing.
    #[arg(long)]
    validate: bool,
}

fn decode64(input: &str) -> Result<String> {
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(input.trim_end_matches('='))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(input.trim_end_matches('=')))
        .context("invalid Shadowsocks base64")?;
    String::from_utf8(bytes).context("invalid Shadowsocks UTF-8")
}

fn parse_ss(source: &str) -> Result<Value> {
    let input = source.split('#').next().unwrap_or_default();
    let input = if input.contains('@') {
        input.to_owned()
    } else {
        decode64(input)?
    };
    let (userinfo, endpoint) = input
        .rsplit_once('@')
        .context("missing Shadowsocks endpoint")?;
    let url = Url::parse(&format!("ss://{endpoint}"))
        .map_err(|_| anyhow!("invalid Shadowsocks endpoint"))?;
    if url.query().is_some() || !matches!(url.path(), "" | "/") {
        bail!("Shadowsocks plugins require an Xray JSON export");
    }
    let host = url
        .host_str()
        .context("missing Shadowsocks host")?
        .trim_matches(['[', ']']);
    let port = url.port().context("missing Shadowsocks port")?;
    let userinfo = percent_decode_str(userinfo)
        .decode_utf8()
        .context("invalid Shadowsocks userinfo")?;
    let credentials = if userinfo.contains(':') {
        userinfo.into_owned()
    } else {
        decode64(&userinfo)?
    };
    let (method, password) = credentials
        .split_once(':')
        .context("missing Shadowsocks credentials")?;
    if method.is_empty() || password.is_empty() || port == 0 {
        bail!("invalid Shadowsocks method, password, or port");
    }
    Ok(json!({"protocol":"shadowsocks", "settings":{"servers":[{
        "address":host, "port":port, "method":method, "password":password
    }]}}))
}

fn supported(outbound: &Value) -> bool {
    matches!(
        outbound["protocol"].as_str(),
        Some("shadowsocks" | "vless" | "vmess" | "trojan" | "socks" | "http")
    )
}

fn parse_vless(source: &str) -> Result<Value> {
    let url = Url::parse(source).map_err(|_| anyhow!("invalid VLESS URI"))?;
    let host = url
        .host_str()
        .context("missing VLESS host")?
        .trim_matches(['[', ']']);
    let id = url.username();
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        bail!("invalid VLESS UUID");
    }
    for (key, value) in url.query_pairs() {
        if !matches!(
            (key.as_ref(), value.as_ref()),
            ("type", "tcp" | "raw") | ("security" | "encryption" | "headerType", "none")
        ) {
            bail!("this VLESS URI needs an Xray JSON export");
        }
    }
    let port = url
        .port()
        .filter(|p| *p > 0)
        .context("missing VLESS port")?;
    Ok(json!({"protocol":"vless", "settings":{"vnext":[{
        "address":host, "port":port, "users":[{"id":id,"encryption":"none"}]
    }]}, "streamSettings":{"network":"tcp", "security":"none"}}))
}

fn parse_hysteria(source: &str) -> Result<Value> {
    let url = Url::parse(source)
        .map_err(|_| anyhow!("invalid Hysteria2 URI or unsupported port range"))?;
    let host = url
        .host_str()
        .context("missing Hysteria2 host")?
        .trim_matches(['[', ']']);
    let auth = match url.password() {
        Some(password) => format!("{}:{password}", url.username()),
        None => url.username().to_owned(),
    };
    let password = percent_decode_str(&auth)
        .decode_utf8()
        .context("invalid Hysteria2 password")?;
    let port = url.port().unwrap_or(443);
    if password.is_empty() || port == 0 || !matches!(url.path(), "" | "/") {
        bail!("invalid Hysteria2 password, port, or path");
    }
    let mut sni = host.to_owned();
    let mut insecure = false;
    let mut alpn = Vec::new();
    let mut obfs = None;
    let mut obfs_password = None;
    for (key, value) in url.query_pairs() {
        match (key.as_ref(), value.as_ref()) {
            ("sni", _) if !value.is_empty() => sni = value.into_owned(),
            // Hysteria2 always enables TLS; some exporters make it explicit.
            ("security", "tls") => {}
            ("insecure", "1") => insecure = true,
            ("insecure", "0") => insecure = false,
            ("alpn", _) => {
                for protocol in value.split(',').map(str::trim) {
                    if protocol.is_empty()
                        || protocol.len() > 255
                        || !protocol.bytes().all(|b| b.is_ascii_graphic())
                    {
                        bail!("invalid ALPN value in Hysteria2 URI");
                    }
                    alpn.push(protocol.to_owned());
                }
            }
            ("obfs", "salamander") => obfs = Some("salamander"),
            ("obfs-password", _) if !value.is_empty() => obfs_password = Some(value.into_owned()),
            _ => bail!("unsupported Hysteria2 URI option: {key}"),
        }
    }
    let mut output = json!({"type":"hysteria2", "server":host, "server_port":port,
                              "password":password, "network":"tcp",
                              "tls":{"enabled":true,"server_name":sni,"insecure":insecure}});
    if !alpn.is_empty() {
        output["tls"]["alpn"] = json!(alpn);
    }
    match (obfs, obfs_password) {
        (Some(kind), Some(password)) => output["obfs"] = json!({"type":kind, "password":password}),
        (None, None) => {}
        _ => bail!("Hysteria2 Salamander requires both obfs and obfs-password"),
    }
    Ok(output)
}

fn load_outbound(content: &str, tag: Option<&str>) -> Result<Value> {
    let content = content.trim();
    if let Some(link) = content.strip_prefix("ss://") {
        return parse_ss(link);
    }
    if content.starts_with("vless://") {
        return parse_vless(content);
    }
    if content.starts_with("hysteria2://") || content.starts_with("hy2://") {
        return parse_hysteria(content);
    }
    let doc: Value = serde_json::from_str(content).map_err(|error| {
        anyhow!(
            "expected Xray JSON or a supported share link (JSON line {})",
            error.line()
        )
    })?;
    let outbound = if let Some(items) = doc["outbounds"].as_array() {
        let mut candidates = items.iter().filter(|item| {
            supported(item) && tag.is_none_or(|tag| item["tag"].as_str() == Some(tag))
        });
        let first = candidates
            .next()
            .context("no matching supported outbound")?;
        if candidates.next().is_some() {
            bail!("multiple outbounds match; specify --tag");
        }
        first.clone()
    } else {
        doc
    };
    if !supported(&outbound) {
        bail!("unsupported outbound protocol; export a standalone Xray outbound");
    }
    let stream = &outbound["streamSettings"];
    let xhttp = if stream["xhttpSettings"].is_null() {
        &stream["splithttpSettings"]
    } else {
        &stream["xhttpSettings"]
    };
    let h3 = stream["tlsSettings"]["alpn"]
        .as_array()
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item.as_str().is_some_and(|value| value.starts_with("h3")))
        });
    if !outbound["proxySettings"].is_null()
        || !outbound["sendThrough"].is_null()
        || !stream["sockopt"].is_null()
        || !xhttp["downloadSettings"].is_null()
        || !xhttp["extra"]["downloadSettings"].is_null()
        || h3
        || !matches!(
            stream["network"].as_str().unwrap_or("tcp"),
            "tcp" | "raw" | "ws" | "grpc" | "httpupgrade" | "xhttp" | "splithttp" | "http" | "h2"
        )
    {
        bail!("use a standalone TCP transport without a separate dialer or download path");
    }
    if !stream.is_null() && !stream.is_object() {
        bail!("streamSettings must be an object");
    }
    Ok(outbound)
}

fn read_peers(content: &str, family: Family, paths: usize) -> Result<Vec<IpAddr>> {
    let mut seen = HashSet::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let value = line.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        let addr: IpAddr = value
            .parse()
            .with_context(|| format!("invalid IP on peer list line {}", index + 1))?;
        let list = match addr {
            IpAddr::V4(ip)
                if !ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_link_local()
                    && !ip.is_broadcast()
                    && ip.octets()[0] != 0 =>
            {
                &mut v4
            }
            IpAddr::V6(ip) if (ip.segments()[0] & 0xe000) == 0x2000 => &mut v6,
            _ => bail!("peer list line {} requires a public unicast IP", index + 1),
        };
        if list.len() < paths && seen.insert(addr) {
            list.push(addr);
        }
    }
    let peers = match family {
        Family::Auto => [v6, v4].concat(),
        Family::V4 => v4,
        Family::V6 => v6,
    };
    if peers.is_empty() {
        bail!("no candidates for the selected IP family");
    }
    Ok(peers)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    Fixed(IpAddr),
    Discover { ipv6: bool },
}

impl Peer {
    fn ipv6(self) -> bool {
        match self {
            Self::Fixed(addr) => addr.is_ipv6(),
            Self::Discover { ipv6 } => ipv6,
        }
    }

    fn label(self) -> String {
        match self {
            Self::Fixed(addr) => addr.to_string(),
            Self::Discover { ipv6: true } => "auto-v6".to_owned(),
            Self::Discover { ipv6: false } => "auto-v4".to_owned(),
        }
    }
}

fn candidates(fixed: Vec<IpAddr>, family: Family, discover: bool) -> Vec<Peer> {
    let reserved = if !discover {
        0
    } else if matches!(family, Family::Auto) {
        2
    } else {
        1
    };
    let mut peers: Vec<_> = fixed
        .into_iter()
        .take(30 - reserved)
        .map(Peer::Fixed)
        .collect();
    if discover && !matches!(family, Family::V4) {
        peers.push(Peer::Discover { ipv6: true });
    }
    if discover && !matches!(family, Family::V6) {
        peers.push(Peer::Discover { ipv6: false });
    }
    peers
}

#[derive(Clone, Copy)]
struct Lane {
    peer: Peer,
    aether: u16,
    xray: u16,
}

fn peer_rotation(catalog: &[IpAddr], lanes: &[Lane], index: usize) -> Vec<Peer> {
    let selected = lanes[index].peer;
    let Peer::Fixed(addr) = selected else {
        return vec![selected];
    };
    let family_slots: Vec<_> = lanes
        .iter()
        .filter(|lane| matches!(lane.peer, Peer::Fixed(ip) if ip.is_ipv6() == addr.is_ipv6()))
        .map(|lane| lane.peer)
        .collect();
    let offset = family_slots
        .iter()
        .position(|&peer| peer == selected)
        .unwrap();
    catalog
        .iter()
        .copied()
        .filter(|ip| ip.is_ipv6() == addr.is_ipv6())
        .skip(offset)
        .step_by(family_slots.len())
        .map(Peer::Fixed)
        .collect()
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn assign_ports(peers: Vec<Peer>) -> Result<Vec<Lane>> {
    let mut reservations = Vec::with_capacity(peers.len() * 2);
    let mut lanes = Vec::with_capacity(peers.len());
    for peer in peers {
        let mut reserve = || -> Result<u16> {
            let listener = PortReservation::bind(loopback(0))?;
            let port = listener.local_addr()?.port();
            reservations.push(listener);
            Ok(port)
        };
        lanes.push(Lane {
            peer,
            aether: reserve()?,
            xray: reserve()?,
        });
    }
    Ok(lanes)
}

fn render(outbound: &Value, lanes: &[Lane], auth: Option<(&str, &str)>) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({"tag":"reject", "protocol":"blackhole"})];
    let mut rules = Vec::new();
    for (index, lane) in lanes.iter().enumerate() {
        let ingress = format!("socks-{index}");
        let target = format!("proxy-{index}");
        let carrier = format!("aether-{index}");
        let settings = match auth {
            Some((username, password)) => json!({"udp":false, "auth":"password",
                                                   "accounts":[{"user":username, "pass":password}]}),
            None => json!({"udp":false, "auth":"noauth"}),
        };
        inbounds.push(
            json!({"tag":ingress, "listen":"127.0.0.1", "port":lane.xray,
                             "protocol":"socks", "settings":settings}),
        );
        let mut clone = outbound.clone();
        clone["tag"] = json!(target);
        clone["streamSettings"]["sockopt"] = json!({"dialerProxy":carrier});
        outbounds.push(clone);
        outbounds.push(json!({"tag":carrier, "protocol":"socks",
                              "settings":{"servers":[{"address":"127.0.0.1", "port":lane.aether}]}}));
        rules.push(json!({"type":"field", "inboundTag":[ingress], "outboundTag":target}));
    }
    json!({"log":{"loglevel":"warning"}, "inbounds":inbounds,
           "outbounds":outbounds, "routing":{"rules":rules}})
}

fn render_hysteria(outbound: &Value, lanes: &[Lane], auth: Option<(&str, &str)>) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({"tag":"reject", "type":"block"})];
    let mut rules = Vec::new();
    for (index, lane) in lanes.iter().enumerate() {
        let ingress = format!("socks-{index}");
        let target = format!("hy2-{index}");
        let carrier = format!("aether-{index}");
        let mut inbound =
            json!({"tag":ingress, "type":"socks", "listen":"127.0.0.1", "listen_port":lane.xray});
        if let Some((username, password)) = auth {
            inbound["users"] = json!([{"username":username, "password":password}]);
        }
        inbounds.push(inbound);
        let mut proxy = outbound.clone();
        proxy["tag"] = json!(target);
        proxy["detour"] = json!(carrier);
        outbounds.push(proxy);
        outbounds.push(json!({"tag":carrier,"type":"socks","server":"127.0.0.1",
                              "server_port":lane.aether,"version":"5"}));
        rules.push(json!({"inbound":[ingress],"action":"route","outbound":target}));
    }
    json!({"log":{"level":"warn"},"inbounds":inbounds,"outbounds":outbounds,
           "route":{"rules":rules,"final":"reject"}})
}

fn directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

fn start_aether(args: &Args, lane: Lane, state: &Path, transport: &str) -> Result<Child> {
    let log_path = state.join("core.log");
    if log_path.is_file() {
        fs::rename(&log_path, state.join("previous.log"))?;
    }
    let log = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(log_path)?;
    let stderr = log.try_clone()?;
    let mut command = Command::new(&args.aether);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("AETHER_")
        {
            command.env_remove(key);
        }
    }
    command.args(["--masque", transport]);
    match lane.peer {
        Peer::Fixed(addr) => {
            command
                .arg("--peer")
                .arg(SocketAddr::new(addr, args.peer_port).to_string());
            command.arg("--no-quick-reconnect");
        }
        Peer::Discover { .. } => {
            command.args(["--scan", "balanced", "--quick-reconnect"]);
        }
    }
    command
        .arg("--ip")
        .arg(if lane.peer.ipv6() { "v6" } else { "v4" })
        .arg("--config")
        .arg(state.join("identity.toml"))
        .env("AETHER_SOCKS", loopback(lane.aether).to_string())
        .env("HOME", state)
        .current_dir(state)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("could not start Aether for {}", lane.peer.label()))
}

fn curl_config_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

async fn probe(args: &Args, lane: Lane, auth: Option<(&str, &str)>) -> Result<Option<f64>> {
    use tokio::io::AsyncWriteExt;
    let mut curl = Command::new("curl");
    curl.args([
        "--disable",
        "--config",
        "-",
        "--fail",
        "--silent",
        "--noproxy",
        "",
        "--max-time",
        "8",
        "--output",
        "/dev/null",
        "--proxy",
    ])
    .arg(format!("socks5h://{}", loopback(lane.xray)))
    .args(["--write-out", "%{time_starttransfer}"])
    .arg(args.check_url.as_str())
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    let mut child = curl
        .spawn()
        .context("could not start curl for the health check")?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Some((username, password)) = auth {
            let credentials = curl_config_quote(&format!("{username}:{password}"));
            stdin
                .write_all(format!("proxy-user = \"{credentials}\"\n").as_bytes())
                .await?;
        }
    }
    let Ok(Ok(output)) = timeout(Duration::from_secs(10), child.wait_with_output()).await else {
        return Ok(None);
    };
    if !output.status.success() {
        return Ok(None);
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|seconds| seconds * 1000.0))
}

#[derive(Clone, Copy, Debug)]
struct Quality {
    latency: f64,
    jitter: f64,
}

fn measure(samples: &VecDeque<f64>) -> Option<Quality> {
    if samples.len() < 3 {
        return None;
    }
    let mut sorted: Vec<_> = samples.iter().copied().collect();
    sorted.sort_by(f64::total_cmp);
    Some(Quality {
        latency: sorted[sorted.len() / 2],
        jitter: sorted[sorted.len() - 1] - sorted[0],
    })
}

fn stable(quality: Quality) -> bool {
    quality.jitter <= (quality.latency * 0.15).max(15.0)
}

async fn monitor(
    args: std::sync::Arc<Args>,
    mut lane: Lane,
    ready: watch::Sender<Option<Quality>>,
    auth: Option<std::sync::Arc<(String, String)>>,
    rotation: Vec<Peer>,
    load: Arc<Load>,
    stagger: usize,
) -> Result<()> {
    let timeout_secs = if matches!(lane.peer, Peer::Discover { .. }) {
        95
    } else {
        40
    };
    let auth = auth
        .as_deref()
        .map(|(user, password)| (user.as_str(), password.as_str()));
    let mut transport = args.transport.initial();
    let mut index = 0;
    let mut attempts = 0;
    sleep(Duration::from_millis(stagger as u64 * 250)).await;
    loop {
        lane.peer = rotation[index];
        let label = lane.peer.label();
        let state = args.state.join(label.replace(':', "_"));
        directory(&state)?;
        eprintln!("{label} trying MASQUE {}", &transport[2..]);
        let mut child = start_aether(&args, lane, &state, transport)?;
        let mut samples = VecDeque::with_capacity(5);
        let mut last_stable = false;
        let start = Instant::now();
        let mut rotate_now = false;
        let mut last_success = Instant::now();
        loop {
            let result = tokio::select! {
                exit = child.wait() => {
                    eprintln!("{label} Aether exited: {}", exit?);
                    break;
                }
                result = probe(&args, lane, auth) => result?,
            };
            if let Some(value) = result {
                last_success = Instant::now();
                if samples.len() == 5 {
                    samples.pop_front();
                }
                samples.push_back(value);
            } else if last_success.elapsed() >= Duration::from_secs(timeout_secs) {
                eprintln!(
                    "{} restarting Aether after consecutive failed checks",
                    label
                );
                child.kill().await?;
                break;
            } else {
                samples.clear();
            }
            let quality = measure(&samples).filter(|q| stable(*q));
            if quality.is_some() != last_stable {
                if let Some(q) = quality {
                    eprintln!(
                        "{label} ready ({}) response={:.0}ms spread={:.0}ms",
                        &transport[2..],
                        q.latency,
                        q.jitter
                    );
                } else {
                    eprintln!("{label} unavailable or unstable; continuing checks");
                }
                last_stable = quality.is_some();
            }
            let retest = if quality.is_some() {
                180 + stagger as u64 * 7
            } else {
                65
            };
            rotate_now |= rotation.len() > 1 && start.elapsed() >= Duration::from_secs(retest);
            ready.send_replace(if rotate_now { None } else { quality });
            if rotate_now && load.active.load(Ordering::Relaxed) == 0 {
                child.kill().await?;
                break;
            }
            let delay = if quality.is_some() { 10 } else { 4 };
            tokio::select! {
                exit = child.wait() => {
                    eprintln!("{label} Aether exited: {}", exit?);
                    break;
                }
                _ = sleep(Duration::from_secs(delay)) => {}
            }
        }
        ready.send_replace(None);
        attempts += 1;
        if rotation.len() > 1
            && (rotate_now
                || attempts
                    >= if matches!(args.transport, Transport::Auto) {
                        2
                    } else {
                        1
                    })
        {
            index = (index + 1) % rotation.len();
            attempts = 0;
            transport = args.transport.initial();
        } else {
            transport = args.transport.next(transport);
        }
        sleep(Duration::from_secs(4)).await;
    }
}

fn healthy_indices(lanes: &[(Lane, watch::Receiver<Option<Quality>>)]) -> Vec<usize> {
    let measured: Vec<_> = lanes
        .iter()
        .enumerate()
        .filter_map(|(index, (_, ready))| {
            ready
                .borrow()
                .filter(|q| stable(*q))
                .map(|q| (index, q.latency))
        })
        .collect();
    let best = measured
        .iter()
        .map(|(_, latency)| *latency)
        .fold(f64::INFINITY, f64::min);
    let mut healthy: Vec<_> = measured
        .into_iter()
        .filter_map(|(index, latency)| {
            (latency <= best + (best * 0.20).clamp(10.0, 30.0)).then_some(index)
        })
        .collect();
    if healthy.iter().any(|index| lanes[*index].0.peer.ipv6()) {
        healthy.retain(|index| lanes[*index].0.peer.ipv6());
    }
    if healthy
        .iter()
        .any(|index| matches!(lanes[*index].0.peer, Peer::Fixed(_)))
    {
        healthy.retain(|index| matches!(lanes[*index].0.peer, Peer::Fixed(_)));
    }
    healthy
}

#[derive(Default)]
struct Load {
    active: AtomicUsize,
    upload: AtomicU64,
    download: AtomicU64,
}

#[derive(Default)]
struct PathRates {
    upload: f64,
    download: f64,
    idle_intervals: u8,
}

impl PathRates {
    fn sample(&mut self, load: &Load) {
        fn update(rate: &mut f64, bytes: u64) {
            if bytes >= 65536 {
                let sample = bytes as f64;
                *rate = if *rate == 0.0 {
                    sample
                } else {
                    0.75 * *rate + 0.25 * sample
                };
            }
        }
        let up = load.upload.swap(0, Ordering::Relaxed);
        let down = load.download.swap(0, Ordering::Relaxed);
        if up.max(down) >= 65536 {
            self.idle_intervals = 0;
            update(&mut self.upload, up);
            update(&mut self.download, down);
        } else {
            self.idle_intervals = self.idle_intervals.saturating_add(1);
            if self.idle_intervals >= 30 {
                *self = Self::default();
            }
        }
    }

    fn weight(&self, baseline: f64) -> f64 {
        let measured = self.upload.max(self.download);
        if measured == 0.0 {
            baseline
        } else {
            measured.clamp(baseline / 4.0, baseline * 4.0)
        }
    }
}

struct ActiveConnection<'a>(&'a AtomicUsize);

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn copy_direction(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    counter: &AtomicU64,
) -> std::io::Result<()> {
    let mut buffer = vec![0; 32768];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buffer[..count]).await?;
        counter.fetch_add(count as u64, Ordering::Relaxed);
    }
}

async fn connect_lane(
    mut client: TcpStream,
    targets: Vec<(SocketAddr, Arc<Load>, watch::Receiver<Option<Quality>>)>,
) {
    for (target, load, ready) in targets {
        if ready.borrow().is_none() {
            continue;
        }
        load.active.fetch_add(1, Ordering::Relaxed);
        let _connection = ActiveConnection(&load.active);
        if let Ok(Ok(mut proxy)) = timeout(Duration::from_secs(2), TcpStream::connect(target)).await
        {
            let (mut client_rx, mut client_tx) = client.split();
            let (mut proxy_rx, mut proxy_tx) = proxy.split();
            let _ = tokio::try_join!(
                copy_direction(&mut client_rx, &mut proxy_tx, &load.upload),
                copy_direction(&mut proxy_rx, &mut client_tx, &load.download),
            );
            return;
        }
    }
}

fn credentials(args: &Args) -> Result<Option<(String, String)>> {
    let Some((username, path)) = args.username.as_ref().zip(args.password_file.as_ref()) else {
        if !args.listen.ip().is_loopback() {
            bail!("a non-loopback listener requires --username and --password-file");
        }
        return Ok(None);
    };
    let password = fs::read_to_string(path)?
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    if username.is_empty()
        || username.contains(':')
        || password.is_empty()
        || username.len() > 255
        || password.len() > 255
        || username
            .chars()
            .chain(password.chars())
            .any(char::is_control)
    {
        bail!("invalid SOCKS credentials");
    }
    Ok(Some((username.clone(), password)))
}

async fn run(args: Args) -> Result<()> {
    let outbound = load_outbound(&fs::read_to_string(&args.config)?, args.tag.as_deref())?;
    let peer_list = fs::read_to_string(&args.peers)?;
    let catalog = read_peers(&peer_list, args.family, usize::MAX)?;
    let peers = read_peers(&peer_list, args.family, usize::from(args.paths))?;
    let peers = candidates(peers, args.family, args.discover);
    let auth = credentials(&args)?.map(std::sync::Arc::new);
    if args.validate {
        let v6 = peers.iter().filter(|peer| peer.ipv6()).count();
        println!(
            "Valid input. {} fixed candidates. IPv6 slots: {v6}. IPv4 slots: {}.",
            catalog.len(),
            peers.len() - v6
        );
        return Ok(());
    }
    if !matches!(args.check_url.scheme(), "http" | "https") || args.listen.port() == 0 {
        bail!("health check requires HTTP(S) and a nonzero listener port");
    }
    directory(&args.state)?;
    let state = args.state.canonicalize()?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(state.join(".lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context("state directory already in use")?;
    let listener = TcpListener::bind(args.listen)
        .await
        .context("could not bind SOCKS5 listener")?;
    let lanes = assign_ports(peers)?;
    let temporary = tempfile::tempdir()?;
    let config = temporary.path().join("xray.json");
    let file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config)?;
    let hysteria = outbound["type"] == "hysteria2";
    let local_auth = auth.as_deref().map(|(u, p)| (u.as_str(), p.as_str()));
    let settings = if hysteria {
        render_hysteria(&outbound, &lanes, local_auth)
    } else {
        render(&outbound, &lanes, local_auth)
    };
    serde_json::to_writer(file, &settings)?;
    let aether = args
        .aether
        .canonicalize()
        .context("existing Aether binary not found")?;
    let args = std::sync::Arc::new(Args {
        state,
        aether,
        ..args
    });
    let (core_binary, check_args, run_args): (&Path, &[&str], &[&str]) = if hysteria {
        (&args.sing_box, &["check", "-c"], &["run", "-c"])
    } else {
        (
            &args.xray,
            &["run", "-test", "-config"],
            &["run", "-config"],
        )
    };
    let status = Command::new(core_binary)
        .args(check_args)
        .arg(&config)
        .kill_on_drop(true)
        .status()
        .await
        .with_context(|| format!("could not run {}", core_binary.display()))?;
    if !status.success() {
        bail!("{} rejected the configuration", core_binary.display());
    }
    let mut core = Command::new(core_binary)
        .args(run_args)
        .arg(&config)
        .kill_on_drop(true)
        .spawn()?;
    let mut monitors = JoinSet::new();
    let mut active = Vec::new();
    let loads: Vec<_> = (0..lanes.len())
        .map(|_| Arc::new(Load::default()))
        .collect();
    for (index, &lane) in lanes.iter().enumerate() {
        let (tx, rx) = watch::channel(None);
        let rotation = peer_rotation(&catalog, &lanes, index);
        monitors.spawn(monitor(
            args.clone(),
            lane,
            tx,
            auth.clone(),
            rotation,
            loads[index].clone(),
            index,
        ));
        active.push((lane, rx));
    }
    let mut clients = JoinSet::new();
    let mut rates: Vec<_> = (0..active.len()).map(|_| PathRates::default()).collect();
    let mut samples = interval(Duration::from_secs(1));
    samples.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut cursor = 0usize;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    println!(
        "SOCKS5 at {}; waiting for healthy MASQUE paths",
        args.listen
    );
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            status = core.wait() => bail!("{} exited: {}", core_binary.display(), status?),
            monitor = monitors.join_next() => {
                if let Some(result) = monitor {
                    result??;
                }
                bail!("MASQUE lane supervisor stopped");
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
            _ = samples.tick() => {
                for (rate, load) in rates.iter_mut().zip(&loads) { rate.sample(load); }
            }
            incoming = listener.accept(), if clients.len() < 1024 => {
                let (client, _) = incoming?;
                let mut choices = healthy_indices(&active);
                if !choices.is_empty() {
                    let rotation = cursor % choices.len();
                    choices.rotate_left(rotation);
                    cursor = cursor.wrapping_add(1);
                    let baseline = choices.iter().map(|&i| rates[i].upload.max(rates[i].download))
                        .fold(262144.0_f64, f64::max);
                    let cost = |i: usize| (loads[i].active.load(Ordering::Relaxed) + 1) as f64 / rates[i].weight(baseline);
                    choices.sort_by(|&left, &right| cost(left).total_cmp(&cost(right)));
                    let targets = choices.into_iter().map(|index| (
                        loopback(active[index].0.xray), loads[index].clone(), active[index].1.clone(),
                    )).collect();
                    clients.spawn(connect_lane(client, targets));
                }
            }
        }
    }
    clients.shutdown().await;
    monitors.shutdown().await;
    let _ = core.kill().await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    run(Args::parse()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_rates_distinguish_active_transfers_and_expire_when_idle() {
        let load = Load::default();
        let mut rates = PathRates::default();
        load.upload.store(1000, Ordering::Relaxed);
        load.download.store(2_000_000, Ordering::Relaxed);
        rates.sample(&load);
        assert_eq!(rates.upload, 0.0);
        assert_eq!(rates.download, 2_000_000.0);
        assert!(rates.weight(1_000_000.0) > PathRates::default().weight(1_000_000.0));
        for _ in 0..30 {
            rates.sample(&load);
        }
        assert_eq!(rates.download, 0.0);
        let fixed = (1..=30)
            .map(|i| IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)))
            .collect();
        assert_eq!(candidates(fixed, Family::Auto, true).len(), 30);
    }

    #[test]
    fn share_links_preserve_transport_and_use_the_configured_carrier() {
        let plain = load_outbound("vless://00000000-0000-4000-8000-000000000001@origin.example:443?encryption=none&security=none&type=tcp", None).unwrap();
        assert_eq!(plain["settings"]["vnext"][0]["address"], "origin.example");
        let tunnel = load_outbound("hysteria2://user:p%40ss@[2001:db8::2]:443?alpn=h3%2Ch2%2Chttp%2F1.1&obfs=salamander&obfs-password=fixture&security=tls&sni=origin.example#test", None).unwrap();
        assert_eq!(tunnel["password"], "user:p@ss");
        assert_eq!(tunnel["tls"]["alpn"], json!(["h3", "h2", "http/1.1"]));
        assert_eq!(tunnel["tls"]["enabled"], true);
        assert_eq!(tunnel["tls"]["server_name"], "origin.example");
        assert_eq!(tunnel["obfs"]["type"], "salamander");
        assert!(load_outbound("hy2://test@origin.example:443?security=none", None).is_err());
        assert!(load_outbound("hy2://test@origin.example:443?alpn=", None).is_err());
        let lane = Lane {
            peer: Peer::Fixed("162.159.198.1".parse().unwrap()),
            aether: 10001,
            xray: 10002,
        };
        let result = render_hysteria(&tunnel, &[lane], None);
        assert_eq!(result["outbounds"][1]["detour"], "aether-0");
        assert_eq!(result["route"]["final"], "reject");
        assert_eq!(Transport::Auto.next("--h3"), "--h2");
        assert_eq!(Transport::H3.next("--h3"), "--h3");
    }

    #[test]
    fn shadowsocks_and_export_keep_protocol_credentials() {
        let config = load_outbound("ss://YWVzLTI1Ni1nY206cGEvc3M@[2001:db8::2]:443", None).unwrap();
        assert_eq!(config["settings"]["servers"][0]["password"], "pa/ss");
        assert_eq!(config["settings"]["servers"][0]["address"], "2001:db8::2");
        let multi = r#"{"outbounds":[{"protocol":"freedom"},{"protocol":"vless","tag":"a"},
                                      {"protocol":"vmess","tag":"b"}]}"#;
        assert!(load_outbound(multi, None).is_err());
        assert_eq!(
            load_outbound(multi, Some("b")).unwrap()["protocol"],
            "vmess"
        );
    }

    #[test]
    fn peer_family_limits_and_preference() {
        let peers = read_peers(
            "1.1.1.1\n2606:4700:4700::1111\n1.1.1.1\n8.8.8.8\n",
            Family::Auto,
            1,
        )
        .unwrap();
        let lanes = assign_ports(candidates(peers, Family::Auto, true)).unwrap();
        let good = Some(Quality {
            latency: 100.0,
            jitter: 5.0,
        });
        let (tx6, rx6) = watch::channel(None);
        let (_tx4, rx4) = watch::channel(good);
        let (auto6, rx_auto6) = watch::channel(None);
        let active = [(lanes[0], rx6), (lanes[1], rx4), (lanes[2], rx_auto6)];
        assert_eq!(healthy_indices(&active), vec![1]);
        auto6.send_replace(good);
        assert_eq!(healthy_indices(&active), vec![2]);
        tx6.send_replace(good);
        assert_eq!(healthy_indices(&active), vec![0]);
    }

    #[test]
    fn chooses_close_stable_paths_and_replaces_degraded_paths() {
        let catalog = read_peers(include_str!("../peers"), Family::V4, 6).unwrap();
        let lanes = assign_ports(candidates(catalog, Family::V4, false)).unwrap();
        let quality = [
            (100.0, 3.0),
            (105.0, 7.0),
            (110.0, 6.0),
            (400.0, 5.0),
            (500.0, 10.0),
            (102.0, 80.0),
        ];
        let (senders, active): (Vec<_>, Vec<_>) = lanes
            .into_iter()
            .zip(quality)
            .map(|(lane, (latency, jitter))| {
                let (sender, receiver) = watch::channel(Some(Quality { latency, jitter }));
                (sender, (lane, receiver))
            })
            .unzip();
        assert_eq!(healthy_indices(&active), vec![0, 1, 2]);
        senders[0].send_replace(None);
        senders[5].send_replace(measure(&VecDeque::from([103.0, 105.0, 104.0])));
        assert_eq!(healthy_indices(&active), vec![1, 2, 5]);
    }

    #[test]
    fn sweep_covers_the_entire_catalog_without_shared_fixed_candidates() {
        let list = include_str!("../peers");
        let catalog = read_peers(list, Family::Auto, usize::MAX).unwrap();
        let initial = read_peers(list, Family::Auto, 2).unwrap();
        let lanes = assign_ports(candidates(initial, Family::Auto, true)).unwrap();
        let mut visited = HashSet::new();
        for index in 0..lanes.len() {
            let rotation = peer_rotation(&catalog, &lanes, index);
            assert_eq!(rotation[0], lanes[index].peer);
            for peer in rotation {
                if let Peer::Fixed(addr) = peer {
                    assert!(visited.insert(addr));
                }
            }
        }
        assert_eq!(visited, catalog.into_iter().collect());
    }
    #[test]
    fn routes_use_only_aether_and_reject_unhandled_flows() {
        let outbound = json!({"protocol":"vless","streamSettings":{"security":"tls"}});
        let lane = Lane {
            peer: Peer::Fixed("1.1.1.1".parse().unwrap()),
            aether: 10001,
            xray: 10002,
        };
        let config = render(&outbound, &[lane], Some(("user", "password")));
        assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
        assert_eq!(
            config["outbounds"][1]["streamSettings"]["sockopt"]["dialerProxy"],
            "aether-0"
        );
        assert_eq!(config["inbounds"][0]["settings"]["auth"], "password");
        assert_eq!(config["inbounds"][0]["settings"]["udp"], false);
        assert!(load_outbound(
            r#"{"protocol":"vless","streamSettings":{"network":"kcp"}}"#,
            None
        )
        .is_err());
    }
}
