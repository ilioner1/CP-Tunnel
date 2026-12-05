use std::{env, fs, io::{self, Read}, net::{Ipv4Addr, Ipv6Addr}, path::Path};
use std::os::unix::fs::DirBuilderExt;

const CLIENT: &str = include_str!("client.example.json");
const EXIT: &str = include_str!("origin.example.json");
const EXAMPLE_ID: &str = "11111111-1111-4111-8111-111111111111";

fn domain(name: &str) -> bool {
    name.len() <= 253 && name.split('.').all(|label|
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') &&
        !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 4 {
        return Err("usage: pair UPLOAD_DNS EXIT_DNS EXIT_IP NEW_DIRECTORY".into());
    }
    let (upload, exit, origin) = (&args[0], &args[1], &args[2]);
    if !domain(upload) || !domain(exit) || upload.eq_ignore_ascii_case(exit) {
        return Err("provide distinct upload and exit DNS names".into());
    }
    if origin.parse::<Ipv4Addr>().is_err() && origin.parse::<Ipv6Addr>().is_err() {
        return Err("expected a literal exit IP".into());
    }
    let mut random = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    random[6] = (random[6] & 15) | 64;
    random[8] = (random[8] & 63) | 128;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let uuid = format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
    let client = CLIENT.replace("192.0.2.10", upload).replace("198.51.100.20", exit)
        .replace("origin.example.net", exit).replace(EXAMPLE_ID, &uuid);
    let config = EXIT.replace(EXAMPLE_ID, &uuid).replace("/etc/xray/", &format!("/etc/letsencrypt/live/{exit}/"));
    let dir = Path::new(&args[3]);
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let write = || -> io::Result<()> {
        fs::write(dir.join("client.json"), client)?;
        fs::write(dir.join("exit.json"), config)?;
        fs::write(dir.join("origins"), format!("{origin}\n"))
    };
    write()?;
    println!("Created client.json, exit.json and origins in {}", dir.display());
    Ok(())
}
