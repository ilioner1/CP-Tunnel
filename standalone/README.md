# Direct split XHTTP

The Rust TCP relay runs on the Iran host. The client's Xray core sends XHTTP uploads through it and opens the download connection directly to the foreign IP. Both legs terminate at the same Xray instance. TLS terminates there. No CDN is involved.

## Foreign server

In Sanaei create a VLESS XHTTP inbound on TCP 8880 with path /split, TLS, HTTP/2 and a new client UUID. Alternatively configure a standalone Xray with origin.example.json. Replace the example UUID and install your certificate and key. Allow the inbound from clients and the Iran relay. The same origin serves both paths.

## Iran server (Linux, Rust 1.74+)

Run from this directory. Replace the documentation IP with the foreign server IP. Multiple entries must be addresses that route to the same Xray process. The relay checks TCP reachability and latency of configured addresses only, with at most five probe starts per second. It ranks new connections and never moves an established stream. A single foreign IP needs one entry.

```sh
rustc --edition 2021 -O relay.rs -o split-relay
sudo install -m755 split-relay /usr/local/bin/split-relay
sudo install -d /etc/split-relay
echo 198.51.100.20 | sudo tee /etc/split-relay/origins
sudo install -m644 split-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now split-relay
```

Allow inbound TCP 8880 on Iran and outbound TCP 8880 to the configured origins. Check port availability first. To stop: `sudo systemctl disable --now split-relay`.

## Phone

Import client.example.json as a full custom Xray profile. Replace 192.0.2.10 with the Iran IP, 198.51.100.20 with the directly reachable foreign IP, and the UUID with your own. Replace **both** occurrences of origin.example.net with the certificate identity. With a trusted certificate for the raw IP, use that IP as serverName. TLS verification remains enabled. A DNS certificate name can be used even though both addresses dialed are IP literals.

## Verify the traffic split

Download a large uncached file through the client. On Iran, compare interface RX/TX before and after and inspect `journalctl -u split-relay` for closed connections. Request bodies and control traffic cross Iran. The downloaded file body should cross the direct foreign connection. A client network that cannot reach the foreign address cannot use this download path. The probe checks the Iran-to-origin leg only.

Run `bash test.sh` on Linux with Rust, Xray, OpenSSL, curl, jq and Python 3 for the 4 MiB split-path integration test.
