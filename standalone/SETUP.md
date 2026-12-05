# Independent split-XHTTP deployment (Linux)
Build the relay and pair generator in this directory with Rust 1.74 or newer.
The relay is based on ilioner1/masque-socks-relay, branch rust-direct-xhttp.
The pair generator prepares one password-equivalent client UUID, an exit config
and an origin list. Keep the generated directory private. Port 8880/TCP must
be available on both hosts. Both connections terminate TLS at the exit.
The upload address points to Iran, and the download address points to the exit.
This standalone directory does not use the CP Tunnel installer or binary.

On a trusted Linux machine:
```sh
rustc --edition 2021 -O pair.rs -o pair
read -r -p "Public IP of the exit: " exit_ip
./pair m.carmrkt.ir l.carmrkt.ir "$exit_ip" pair-files
```
Transfer only pair-files/origins to Iran and pair-files/exit.json to the exit.
Give client.json to the client as a private full Xray profile.
On the exit, install a compatible Xray executable and the certificate for
l.carmrkt.ir at the paths in exit.json. To verify and run on a fresh host:
```sh
sudo xray run -test -config ./exit.json && sudo xray run -config ./exit.json
```
On Iran, from the standalone source directory with the uploaded origins file:
```sh
rustc --edition 2021 -O relay.rs -o independent-upload
./independent-upload 0.0.0.0:8880 ./origins
```
These foreground commands are for an initial connection test. On Linux, run
bash test.sh for the loopback integration test; dependencies are listed in README.md.
This implementation uses external Xray for VLESS/XHTTP and includes no publisher
check-in. It is an independent direct-mode implementation. The upstream dashboard,
user-management commands, mTLS backhaul and panel path registration are outside
its current feature set.
