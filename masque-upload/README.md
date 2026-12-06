# MASQUE upload backhaul

This update pairs the existing Iran upload listener on TCP 8880 with an
authenticated gateway on outside TCP 18443. The gateway forwards streams to
the existing outside XHTTP listener on TCP 18880. Client downloads still dial
the XHTTP listener directly. The client split profile and domains are unchanged.

The client uses the operator-supplied list of approved MASQUE peers, checking
at most 40 per second with at most 50 connection attempts in flight and 500
active paths. It prefers the lowest-latency path with queue room and moves
traffic to other paths under backpressure. Queue occupancy does not measure
the maximum bandwidth of a peer. Both the Rust client and Python gateway
are based on ilioner1/masque-socks-relay's split-upload-v1.

On the outside server, install Python venv support and start the gateway:

```sh
sudo apt-get install -y python3-venv
sudo bash masque-upload/install.sh outside
sudo cat /etc/ily-masque-upload/token
```

Allow TCP 18443 from the MASQUE egress in the host and provider firewalls.
Keep outside TCP 18880 reachable by clients and Iran TCP 8880 reachable by clients.
The gateway uses the Let's Encrypt certificate for l.carmrkt.ir. Restart
ily-masque-gateway.service after renewing that certificate.

On Iran, use a current Cargo toolchain, build essentials, OpenSSL development
headers, a trusted existing Linux Aether binary, and a private file containing
one authorized IPv4 or IPv6 peer per line:

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev
sudo --preserve-env=PATH bash masque-upload/install.sh iran /root/masque-peers.txt /root/aether
```

The installer asks for the private gateway token and verifies the TLS connection
through the new relay. It restores the prior relay if that check fails.
To return to the former route manually on Iran:

```sh
sudo rm /etc/systemd/system/ily-split-upload.service.d/80-masque-upload.conf
sudo systemctl daemon-reload
sudo systemctl restart ily-split-upload.service
```
