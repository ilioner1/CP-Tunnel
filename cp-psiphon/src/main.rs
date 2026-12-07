use std::{
    collections::{BTreeSet, HashSet},
    env, fs,
    io::{self, Write},
    net::Ipv6Addr,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

const REGIONS: &str = "AT BE CA CH CZ DE DK ES FI FR GB IE IN IT JP LT NL NO PL RO RS SE SG US";
const GATEWAY: u16 = 18444;
const ORIGIN: u16 = 18881;
const RELAY: u16 = 18882;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host: String,
    profiles: Vec<Profile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    country: String,
    socks: u16,
    upstream: u16,
    id: String,
}

fn config_path() -> PathBuf {
    env::var_os("CP_PSIPHON_PROFILES")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/etc/cp-psiphon/profiles.json".into())
}

fn country(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

impl Config {
    fn validate(&self) -> Result<()> {
        if !self.host.contains('.') || self.host.len() > 253 ||
            !self.host.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 &&
                    !label.starts_with('-') && !label.ends_with('-') &&
                    label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            bail!("A DNS hostname matching the outside TLS certificate is required");
        }
        if self.profiles.is_empty() {
            bail!("At least one profile is required");
        }
        let mut countries = HashSet::new();
        let mut ports = HashSet::from([GATEWAY, ORIGIN, RELAY]);
        let mut ids = HashSet::new();
        for p in &self.profiles {
            if !country(&p.country) || !countries.insert(&p.country) ||
                p.socks < 1024 || p.upstream < 1024 ||
                !ports.insert(p.socks) || !ports.insert(p.upstream) ||
                !ids.insert(Uuid::parse_str(&p.id).context("Invalid profile UUID")?)
            {
                bail!("Duplicate or invalid profile for {}", p.country);
            }
        }
        Ok(())
    }

    fn read() -> Result<Self> {
        let cfg: Self = serde_json::from_slice(&fs::read(config_path()).context("Read profiles.json")?)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

fn write_config(cfg: &Config, initialize: bool) -> Result<()> {
    cfg.validate()?;
    let path = config_path();
    let parent = path.parent().context("Config path has no parent directory")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".profiles-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&temporary)?;
        serde_json::to_writer_pretty(&mut file, cfg)?;
        writeln!(file)?;
        file.sync_all()?;
        if initialize {
            fs::hard_link(&temporary, &path).context("Profiles already exist or the file cannot be created")?;
        } else {
            fs::rename(&temporary, &path)?;
        }
        Ok(())
    })();
    let _ = fs::remove_file(temporary);
    result
}

fn profile(code: &str, socks: u16, upstream: u16) -> Profile {
    Profile { country: code.to_owned(), socks, upstream, id: Uuid::new_v4().to_string() }
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        bail!("Input closed");
    }
    Ok(line.trim().to_owned())
}

fn menu() -> Result<()> {
    loop {
        let mut cfg = Config::read()?;
        match prompt("1) پورت کشورها  2) افزودن کشور  3) خروج\nانتخاب: ")?.as_str() {
            "1" => {
                for p in &cfg.profiles {
                    println!("{}: socks5h://127.0.0.1:{}", p.country, p.socks);
                }
            }
            "2" => {
                let code = prompt("کد دوحرفی کشور: ")?.to_ascii_uppercase();
                let port = prompt("پورت SOCKS5 روی ایران: ")?.parse::<u16>();
                let used: HashSet<_> = cfg.profiles.iter().flat_map(|p| [p.socks, p.upstream]).collect();
                let upstream = (22001..23000).find(|p| !used.contains(p) && Some(*p) != port.as_ref().ok().copied());
                match (port, upstream) {
                    (Ok(port), Some(upstream)) => {
                        cfg.profiles.push(profile(&code, port, upstream));
                        match write_config(&cfg, false) {
                            Ok(()) => println!("ذخیره شد. همین فایل را روی هر دو سرور اعمال کن."),
                            Err(error) => eprintln!("{error:#}"),
                        }
                    }
                    _ => eprintln!("پورت معتبر وارد کن"),
                }
            }
            "3" => return Ok(()),
            _ => eprintln!("گزینه نامعتبر"),
        }
    }
}

fn iran(cfg: &Config) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for p in &cfg.profiles {
        let inbound = format!("socks-{}", p.country);
        let outbound = format!("split-{}", p.country);
        inbounds.push(json!({
            "tag": inbound, "listen": "127.0.0.1", "port": p.socks, "protocol": "socks",
            "settings": {"udp": false}
        }));
        outbounds.push(json!({
            "tag": outbound, "protocol": "vless",
            "settings": {"vnext": [{"address":"127.0.0.1","port":RELAY,
                "users":[{"id":p.id,"encryption":"none"}]}]},
            "streamSettings": {"network":"xhttp","security":"tls",
                "tlsSettings":{"serverName":cfg.host,"alpn":["h2"]},
                "xhttpSettings":{"path":"/cp-psiphon","mode":"packet-up","extra":{"downloadSettings":{
                    "address":cfg.host,"port":ORIGIN,"network":"xhttp","security":"tls",
                    "tlsSettings":{"serverName":cfg.host,"alpn":["h2"]},
                    "xhttpSettings":{"path":"/cp-psiphon"}
                }}}
            }
        }));
        rules.push(json!({"type":"field","inboundTag":[inbound],"outboundTag":outbound}));
    }
    json!({"inbounds":inbounds,"outbounds":outbounds,"routing":{"rules":rules}})
}

fn outside(cfg: &Config) -> Value {
    let mut clients = Vec::new();
    let mut outbounds = vec![json!({"tag":"reject","protocol":"blackhole"})];
    let mut rules = Vec::new();
    for p in &cfg.profiles {
        let tag = format!("psiphon-{}", p.country);
        let email = format!("{}@cp-psiphon.invalid", p.country);
        clients.push(json!({"id":p.id,"email":email}));
        outbounds.push(json!({"tag":tag,"protocol":"socks",
            "settings":{"servers":[{"address":"127.0.0.1","port":p.upstream}]}}));
        rules.push(json!({"type":"field","inboundTag":["split"],"user":[email],"outboundTag":tag}));
    }
    let certificate_dir = env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from)
        .unwrap_or_else(|| Path::new("/etc/letsencrypt/live").join(&cfg.host));
    json!({
        "inbounds":[{"tag":"split","listen":"0.0.0.0","port":ORIGIN,"protocol":"vless",
            "settings":{"decryption":"none","clients":clients},
            "streamSettings":{"network":"xhttp","security":"tls",
                "tlsSettings":{"alpn":["h2"],"certificates":[{
                    "certificateFile":certificate_dir.join("fullchain.pem"),"keyFile":certificate_dir.join("privkey.pem")
                }]},
                "xhttpSettings":{"path":"/cp-psiphon"}
            }
        }],
        "outbounds":outbounds,"routing":{"rules":rules}
    })
}

fn ipv6_peers(path: &str) -> Result<Vec<Ipv6Addr>> {
    let input = fs::read_to_string(path)?;
    let mut unique = BTreeSet::new();
    let peers: Vec<_> = input.lines().filter_map(|line| {
        let addr = line.split('#').next()?.trim().parse::<Ipv6Addr>().ok()?;
        (addr.segments()[0] & 0xe000 == 0x2000 && unique.insert(addr)).then_some(addr)
    }).take(20).collect();
    if peers.is_empty() { bail!("No global IPv6 peer in {path}"); }
    Ok(peers)
}

fn replace_process(command: &mut Command) -> Result<()> {
    Err(command.exec()).context("Start dependency")
}

fn run(args: &[String]) -> Result<()> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["init", host] => write_config(&Config {
            host: (*host).into(),
            profiles: REGIONS.split_whitespace().enumerate().map(|(i, c)|
                profile(c, 21001 + i as u16, 22001 + i as u16)).collect(),
        }, true),
        ["menu"] => menu(),
        ["countries"] => {
            for p in &Config::read()?.profiles { println!("{}", p.country); }
            Ok(())
        }
        ["host"] => {
            println!("{}", Config::read()?.host);
            Ok(())
        }
        ["render", "iran"] => {
            println!("{}", serde_json::to_string_pretty(&iran(&Config::read()?))?);
            Ok(())
        }
        ["render", "outside"] => {
            println!("{}", serde_json::to_string_pretty(&outside(&Config::read()?))?);
            Ok(())
        }
        ["peers", source] => {
            for address in ipv6_peers(source)? { println!("{address}"); }
            Ok(())
        }
        ["psiphon", region] => {
            let cfg = Config::read()?;
            let p = cfg.profiles.iter().find(|p| p.country == *region).context("Unknown country")?;
            let aether = env::var("CP_PSIPHON_AETHER").unwrap_or_else(|_| "/opt/ily-masque-upload/aether".into());
            let state = Path::new("/var/lib/cp-psiphon/psiphon").join(region);
            fs::create_dir_all(&state)?;
            replace_process(Command::new(aether).args(["--psiphon-only", "--psiphon-region", region, "--bind"])
                .arg(format!("127.0.0.1:{}", p.upstream)).arg("--psiphon-dir").arg(&state))
        }
        _ => bail!("Usage: cp-psiphon init HOST | menu | countries | host | render iran|outside | peers FILE | psiphon CC"),
    }
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_uses_same_origin_for_both_halves_and_fails_closed() {
        let cfg = Config {
            host: "origin.example.net".into(),
            profiles: vec![profile("BR", 21001, 22001), profile("DE", 21002, 22002)],
        };
        cfg.validate().unwrap();
        let upload = iran(&cfg);
        let exit = outside(&cfg);
        let first = &upload["outbounds"][0];
        assert_eq!(first["settings"]["vnext"][0]["port"], RELAY);
        assert_eq!(first["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["port"], ORIGIN);
        assert_eq!(exit["inbounds"][0]["settings"]["clients"][0]["id"], cfg.profiles[0].id);
        assert_eq!(exit["routing"]["rules"][0]["outboundTag"], "psiphon-BR");
        assert_eq!(exit["outbounds"][0]["protocol"], "blackhole");
    }
}
