"""Bond TCP streams over authenticated WebSocket paths."""
import argparse
import asyncio
import contextlib
import hmac
import ipaddress
import json
import os
import socket
import ssl
import struct
import time
import uuid
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path
from urllib.parse import urlsplit

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from aether_transport import lane_dial_options

OPEN, OK, FAIL, DATA, FIN, ACK, RESET, GAP = range(8)
HEADER = struct.Struct("!B16sI")
CHUNK = 16 * 1024
WINDOW = 512
SESSION_BUFFER_FRAMES = 4096
RETRY = 1.0
GAP_WAIT = 0.04
RETRY_TICK = 0.02
MAX_STREAMS = 256
SESSION_GRACE = 45


def frame(kind, stream_id, sequence=0, payload=b""):
    return HEADER.pack(kind, stream_id, sequence) + payload


@dataclass(eq=False)
class Lane:
    websocket: object
    latency: float
    sent: int = 0
    family: int = 0
    jitter: float = 0

    def observe(self, sample):
        if self.latency:
            self.jitter = (3 * self.jitter + abs(self.latency - sample)) / 4
            self.latency = (3 * self.latency + sample) / 4
        else:
            self.latency = sample

    @property
    def stable(self):
        return self.jitter <= max(0.015, self.latency / 5)

    @property
    def buffered(self):
        return self.websocket.transport.get_write_buffer_size()


class Pool:
    def __init__(self):
        self.lanes = []
        self.position = 0
        self.families = {4: [], 6: []}
        self.next_family = 4
        self.available = asyncio.Event()
        self.last_online = time.monotonic()
        self.closed = False

    def add(self, lane):
        self.lanes.append(lane)
        if lane.family:
            self.families[lane.family].append(lane)
        self.available.set()

    def remove(self, lane):
        if lane in self.lanes:
            self.lanes.remove(lane)
            if lane.family:
                self.families[lane.family].remove(lane)
        if not self.lanes:
            self.available.clear()
            self.last_online = time.monotonic()

    def select_lane(self, is_data):
        stable = [lane for lane in self.lanes if lane.stable]
        fastest = min(stable or self.lanes, key=lambda lane: lane.latency)
        if not is_data:
            return fastest
        limit = fastest.latency + max(0.010, min(0.030, fastest.latency / 5))
        start = self.position % len(self.lanes)
        rotated = self.lanes[start:] + self.lanes[:start]
        eligible = [lane for lane in rotated if lane is fastest or lane.stable and lane.latency <= limit]
        lane = min(eligible, key=lambda lane: lane.buffered // CHUNK)
        self.position = self.lanes.index(lane) + 1
        return lane

    async def send(self, message, urgent=False):
        while not self.closed:
            if not self.lanes:
                await asyncio.wait_for(self.available.wait(), SESSION_GRACE)
            if self.closed:
                break
            if not self.lanes:
                continue
            is_data = message[0] == DATA
            lane = self.select_lane(is_data and not urgent)
            try:
                await lane.websocket.send(message)
                if is_data:
                    lane.sent += len(message) - HEADER.size
                return
            except ConnectionClosed:
                self.remove(lane)
        raise ConnectionError("Tunnel closed")


class Stream:
    def __init__(self, session, stream_id):
        self.session = session
        self.id = stream_id
        self.receive_next = 0
        self.send_next = 0
        self.acked = 0
        self.pending = {}
        self.gap = None
        self.requested = None
        self.incoming = {}
        self.received = asyncio.Event()
        self.credit = asyncio.Event()
        self.credit.set()
        self.open_result = asyncio.Event()
        self.ready = False
        self.remote_finished = False
        self.writer = None
        self.task = None

    async def send(self, kind, sequence=0, payload=b""):
        await self.session.pool.send(frame(kind, self.id, sequence, payload))

    async def upload(self, reader):
        while True:
            await self.credit.wait()
            payload = await reader.read(CHUNK)
            await self.session.send_credit.acquire()
            sequence = self.send_next
            self.send_next += 1
            kind = DATA if payload else FIN
            message = frame(kind, self.id, sequence, payload)
            self.pending[sequence] = (message, time.monotonic())
            if len(self.pending) >= WINDOW:
                self.credit.clear()
            await self.session.pool.send(message)
            if kind == FIN:
                return

    async def download(self, writer):
        while not self.remote_finished:
            await self.received.wait()
            while self.receive_next in self.incoming:
                kind, payload, reserved = self.incoming[self.receive_next]
                if kind == FIN:
                    writer.write_eof()
                    await writer.drain()
                    self.remote_finished = True
                else:
                    writer.write(payload)
                    await writer.drain()
                self.incoming.pop(self.receive_next)
                self.session.reorder_frames -= reserved
                self.receive_next += 1
                if self.remote_finished:
                    break
            self.received.clear()
            await self.send(ACK, self.receive_next)

    async def relay(self, reader, writer):
        self.writer = writer
        async with asyncio.TaskGroup() as group:
            group.create_task(self.upload(reader))
            group.create_task(self.download(writer))
        async with asyncio.timeout(SESSION_GRACE):
            while self.pending:
                await asyncio.sleep(0.05)

    def accept(self, kind, sequence, data):
        if kind == ACK:
            if self.acked < sequence <= self.send_next:
                for index in range(self.acked, sequence):
                    if self.pending.pop(index, None) is not None:
                        self.session.send_credit.release()
                self.acked = sequence
                self.credit.set()
        elif kind == GAP and sequence == self.acked and sequence in self.pending:
            self.requested = sequence
        elif kind in (DATA, FIN):
            if not self.remote_finished and self.receive_next <= sequence < self.receive_next + WINDOW:
                reserved = sequence != self.receive_next
                if sequence not in self.incoming and (
                    not reserved or self.session.reorder_frames < SESSION_BUFFER_FRAMES
                ):
                    self.incoming[sequence] = (kind, data, reserved)
                    self.session.reorder_frames += reserved
                    self.received.set()
            elif sequence < self.receive_next:
                self.session.repeat_ack(self)
        elif kind in (OK, FAIL):
            self.ready = kind == OK
            self.open_result.set()
        elif kind == RESET and self.task:
            self.task.cancel()


class Session:
    def __init__(self, gateway=False, allow_private=False, origin_port=8880):
        self.pool = Pool()
        self.send_credit = asyncio.BoundedSemaphore(SESSION_BUFFER_FRAMES)
        self.reorder_frames = 0
        self.streams = {}
        self.retired = {}
        self.gateway = gateway
        self.origin_port = origin_port
        self.allow_private = allow_private
        self.background = set()

    def start(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.background.add(task)
        task.add_done_callback(self.background.discard)
        return task

    def repeat_ack(self, stream):
        async def reply():
            with contextlib.suppress(ConnectionError, TimeoutError):
                await stream.send(ACK, stream.receive_next)
        self.start(reply())

    def retire(self, stream):
        self.streams.pop(stream.id, None)
        self.retired[stream.id] = (time.monotonic(), stream.receive_next)
        for _ in stream.pending:
            self.send_credit.release()
        stream.pending.clear()
        self.reorder_frames -= sum(reserved for _, _, reserved in stream.incoming.values())
        stream.incoming.clear()
        if stream.writer:
            stream.writer.close()

    async def receive(self, websocket):
        async for message in websocket:
            if not isinstance(message, bytes) or len(message) < HEADER.size:
                await websocket.close(code=1002)
                return
            kind, stream_id, sequence = HEADER.unpack_from(message)
            payload = message[HEADER.size:]
            if kind == OPEN and self.gateway and len(payload) <= 512:
                stream = self.streams.get(stream_id)
                if stream is not None:
                    if stream.ready:
                        await stream.send(OK)
                elif stream_id in self.retired or len(self.streams) >= MAX_STREAMS:
                    await self.pool.send(frame(FAIL, stream_id))
                else:
                    stream = Stream(self, stream_id)
                    self.streams[stream_id] = stream
                    stream.task = self.start(self.dial(stream, payload))
            elif stream := self.streams.get(stream_id):
                stream.accept(kind, sequence, payload)
            elif kind in (DATA, FIN) and stream_id in self.retired:
                _, received = self.retired[stream_id]
                await self.pool.send(frame(ACK, stream_id, received))

    async def dial(self, stream, payload):
        try:
            host, port = json.loads(payload)
            if not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Invalid target")
            async with asyncio.timeout(10):
                if (host, port) != ("127.0.0.1", 8880):
                    raise OSError("Unconfigured split origin")
                reader, writer = await asyncio.open_connection("127.0.0.1", self.origin_port)
            stream.writer = writer
            stream.ready = True
            await stream.send(OK)
            await stream.relay(reader, writer)
        except (ValueError, TypeError, OSError, TimeoutError, ExceptionGroup):
            with contextlib.suppress(ConnectionError, TimeoutError):
                await stream.send(RESET if stream.ready else FAIL)
        finally:
            self.retire(stream)

    async def maintain(self):
        while True:
            await asyncio.sleep(RETRY_TICK)
            now = time.monotonic()
            self.retired = {
                key: value for key, value in self.retired.items() if now - value[0] < 2 * SESSION_GRACE
            }
            if not self.pool.lanes:
                if now - self.pool.last_online > SESSION_GRACE:
                    for stream in list(self.streams.values()):
                        if stream.task:
                            stream.task.cancel()
                continue
            for stream in list(self.streams.values()):
                sequence = stream.receive_next
                if stream.incoming and sequence not in stream.incoming:
                    if stream.gap is None or stream.gap[0] != sequence:
                        stream.gap = (sequence, now)
                    elif now - stream.gap[1] >= GAP_WAIT:
                        stream.gap = (sequence, now)
                        with contextlib.suppress(ConnectionError, TimeoutError):
                            await stream.send(GAP, sequence)
                else:
                    stream.gap = None
                request, stream.requested = stream.requested, None
                expired = [
                    (index, message) for index, (message, sent) in stream.pending.items()
                    if now - sent >= (GAP_WAIT if index == request else RETRY)
                ]
                for index, message in expired[:16]:
                    if index in stream.pending:
                        stream.pending[index] = (message, now)
                        with contextlib.suppress(ConnectionError, TimeoutError):
                            await self.pool.send(message, urgent=index == request)

    def close(self):
        self.pool.closed = True
        self.pool.available.set()
        for task in list(self.background):
            task.cancel()


async def open_target(host, port, allow_private):
    addresses = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for _, _, _, _, endpoint in addresses:
        address = ipaddress.ip_address(endpoint[0].split("%")[0])
        if not allow_private and not address.is_global:
            continue
        try:
            return await asyncio.open_connection(str(address), port)
        except OSError:
            continue
    raise OSError("No reachable permitted destination")


async def socks_client(reader, writer, session):
    stream = None
    try:
        async with asyncio.timeout(15):
            version, count = await reader.readexactly(2)
            if version != 5:
                return
            methods = await reader.readexactly(count)
            writer.write(b"\x05\x00" if 0 in methods else b"\x05\xff")
            await writer.drain()
            if 0 not in methods:
                return
            version, command, reserved, address_type = await reader.readexactly(4)
            if version != 5 or reserved != 0 or command != 1:
                await socks_reply(writer, 7)
                return
            if address_type in (1, 4):
                host = str(ipaddress.ip_address(await reader.readexactly(4 if address_type == 1 else 16)))
            elif address_type == 3:
                size = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(size)).decode("ascii")
            else:
                await socks_reply(writer, 8)
                return
            port = int.from_bytes(await reader.readexactly(2), "big")
            if len(session.streams) >= MAX_STREAMS or not session.pool.lanes:
                await socks_reply(writer, 1)
                return
            stream = Stream(session, uuid.uuid4().bytes)
            stream.writer = writer
            stream.task = asyncio.current_task()
            session.streams[stream.id] = stream
            request = json.dumps([host, port]).encode()
            while not stream.open_result.is_set():
                await stream.send(OPEN, payload=request)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stream.open_result.wait(), RETRY)
            await socks_reply(writer, 0 if stream.ready else 5)
        if stream.ready:
            await stream.relay(reader, writer)
    except (OSError, TimeoutError, ValueError, asyncio.IncompleteReadError, ExceptionGroup):
        if stream is not None and session.pool.lanes:
            with contextlib.suppress(ConnectionError, TimeoutError):
                await stream.send(RESET)
    finally:
        if stream is not None:
            session.retire(stream)
        writer.close()


async def socks_reply(writer, code):
    writer.write(bytes((5, code, 0, 1, 0, 0, 0, 0, 0, 0)))
    await writer.drain()


def token():
    secret = os.environ.get("BOND_TOKEN", "")
    if not secret and (directory := os.environ.get("CREDENTIALS_DIRECTORY")):
        secret = (Path(directory) / "bond-token").read_text(encoding="ascii").strip()
    if len(secret) < 32 or not secret.isascii() or any(not c.isalnum() and c not in "-_" for c in secret):
        raise SystemExit("Set BOND_TOKEN to a random URL-safe token of at least 32 characters.")
    return secret


def load_endpoints(filename):
    if not filename:
        return []
    values = []
    for entry in Path(filename).read_text(encoding="utf-8").splitlines():
        entry = entry.split("#", 1)[0].strip()
        if entry:
            values.append(str(ipaddress.ip_address(entry)))
    if len(values) > 10000:
        raise ValueError("Endpoint list cannot exceed 10,000 addresses")
    return list(dict.fromkeys(values))


async def connect_lane(args, authority, address, instance, session, active, selection, tls_context):
    port = authority.port or 443
    warp_mode = args.aether_mode if getattr(args, "aether_bin", None) else None
    family = ipaddress.ip_address(address).version if warp_mode == "masque" else 0
    headers = {"Authorization": "Bearer " + args.secret, "X-Bond-Session": instance}
    if family:
        headers["X-Bond-Path-Family"] = str(family)
    async with contextlib.AsyncExitStack() as resources:
        options = await resources.enter_async_context(lane_dial_options(args, address, authority.hostname, port))
        websocket = await resources.enter_async_context(connect(
            args.url,
            additional_headers=headers,
            server_hostname=authority.hostname,
            ssl=tls_context,
            proxy=None,
            open_timeout=6,
            ping_interval=10,
            ping_timeout=6,
            close_timeout=1,
            compression=None,
            max_size=HEADER.size + CHUNK,
            **options,
        ))
        if await asyncio.wait_for(websocket.recv(), 5) != "ready":
            return
        pong = await websocket.ping()
        latency = await asyncio.wait_for(pong, 5)
        async with selection:
            if len(active) >= args.max_paths:
                candidates = active.items()
                missing_family = family and not session.pool.families[family]
                if family and args.max_paths > 1:
                    candidates = [
                        (peer, lane) for peer, lane in candidates
                        if lane.family == family or len(session.pool.families[lane.family]) > 1
                    ]
                worst_address, worst = max(candidates, key=lambda item: item[1].latency)
                if not (missing_family and args.max_paths > 1) and latency >= worst.latency * 0.8:
                    return
                session.pool.remove(worst)
                active.pop(worst_address, None)
                await worst.websocket.close()
            await websocket.send("join")
            if await asyncio.wait_for(websocket.recv(), 5) != "joined":
                return
            lane = Lane(websocket, latency, family=family)
            active[address] = lane
            session.pool.add(lane)
        transport = f"WARP/{warp_mode}" if warp_mode else "direct"
        def path_counts():
            counts = f"active={len(active)}"
            if family:
                pool = session.pool
                counts += f" ipv4={len(pool.families[4])} ipv6={len(pool.families[6])}"
            return counts

        print(f"Path online {address} RTT={latency*1000:.0f}ms {path_counts()} transport={transport}", flush=True)
        try:
            await session.receive(websocket)
        finally:
            if active.get(address) is lane:
                active.pop(address)
                session.pool.remove(lane)
            print(f"Path offline {address} {path_counts()}", flush=True)


async def discovery(args, authority, session):
    instance = uuid.uuid4().hex
    active = {}
    probes = {}
    selection = asyncio.Lock()
    tls_context = ssl.create_default_context(cafile=args.ca_file)
    while True:
        try:
            addresses = load_endpoints(args.endpoints)
            if getattr(args, "aether_mode", None) == "masque" and getattr(args, "aether_bin", None):
                ipv4 = [address for address in addresses if ":" not in address]
                ipv6 = [address for address in addresses if ":" in address]
                addresses = [address for pair in zip_longest(ipv4, ipv6) for address in pair if address]
            if not addresses:
                if getattr(args, "aether_bin", None):
                    raise ValueError("WARP mode requires a non-empty list of Cloudflare peers")
                resolved = await asyncio.get_running_loop().getaddrinfo(
                    authority.hostname, authority.port or 443, type=socket.SOCK_STREAM
                )
                addresses = list(dict.fromkeys(item[4][0] for item in resolved))
        except (OSError, ValueError) as error:
            print(f"Endpoint list unavailable: {error}", flush=True)
            await asyncio.sleep(5)
            continue
        selected_addresses = set(addresses)
        for address, task in list(probes.items()):
            if address not in selected_addresses:
                if lane := active.get(address):
                    session.pool.remove(lane)
                task.cancel()
                del probes[address]
        for address in addresses:
            for finished in [key for key, task in probes.items() if task.done()]:
                task = probes.pop(finished)
                if not task.cancelled() and (error := task.exception()) is not None:
                    reason = str(error) or type(error).__name__
                    print(f"Path check failed {finished}: {reason}", flush=True)
            if address not in probes and len(probes) < args.max_paths + 64:
                probes[address] = session.start(
                    connect_lane(args, authority, address, instance, session, active, selection, tls_context)
                )
            await asyncio.sleep(1 / args.probe_rate)
        await asyncio.sleep(5)


async def gateway(args):
    sessions = {}
    expected = "Bearer " + args.secret

    async def handler(websocket):
        headers = websocket.request.headers
        try:
            provided = headers.get("Authorization", "")
            instance = uuid.UUID(hex=headers.get("X-Bond-Session", "")).hex
        except (ValueError, KeyError):
            await websocket.close(code=1008)
            return
        if websocket.request.path != args.path or not provided.isascii() or not hmac.compare_digest(provided, expected):
            await websocket.close(code=1008)
            return
        family_headers = headers.get_all("X-Bond-Path-Family")
        family = int(family_headers[0]) if family_headers in (["4"], ["6"]) else 0
        try:
            await websocket.send("ready")
            if await asyncio.wait_for(websocket.recv(), 10) != "join":
                return
            pong = await websocket.ping()
            latency = await asyncio.wait_for(pong, 5)
        except (TimeoutError, ConnectionClosed):
            return
        if instance not in sessions:
            if len(sessions) >= 64:
                await websocket.close(code=1013)
                return
            sessions[instance] = Session(gateway=True, allow_private=args.allow_private_destinations,
                                         origin_port=args.origin_port)
            sessions[instance].start(sessions[instance].maintain())
        session = sessions[instance]
        if len(session.pool.lanes) >= args.max_paths:
            await websocket.close(code=1013)
            return
        lane = Lane(websocket, latency, family=family)
        session.pool.add(lane)
        try:
            await websocket.send("joined")
            async def measure():
                while True:
                    await asyncio.sleep(1)
                    try:
                        pong = await websocket.ping()
                        lane.observe(await asyncio.wait_for(pong, 5))
                    except TimeoutError:
                        await websocket.close(code=1011)
                        return
                    except ConnectionClosed:
                        return

            monitor = asyncio.create_task(measure())
            try:
                await session.receive(websocket)
            finally:
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)
        except ConnectionClosed:
            pass
        finally:
            session.pool.remove(lane)

    tls = None
    if args.cert and args.key:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(args.cert, args.key)
    elif args.cert or args.key or args.bind != "127.0.0.1":
        raise SystemExit("Provide both TLS files or bind to 127.0.0.1 behind a TLS reverse proxy.")

    async with serve(
        handler,
        args.bind,
        args.port,
        ssl=tls,
        compression=None,
        max_size=HEADER.size + CHUNK,
        ping_interval=10,
        ping_timeout=6,
    ):
        print(f"Gateway listening on {args.bind}:{args.port}", flush=True)
        while True:
            await asyncio.sleep(5)
            for identifier, session in list(sessions.items()):
                if not session.pool.lanes and time.monotonic() - session.pool.last_online > SESSION_GRACE:
                    session.close()
                    del sessions[identifier]


async def client(args):
    authority = urlsplit(args.url)
    if authority.scheme != "wss" or not authority.hostname or authority.username or authority.password:
        raise SystemExit("A wss:// URL with a certificate matching the hostname is required.")
    if args.aether_bin:
        args.aether_bin = str(Path(args.aether_bin).resolve())
        if not os.access(args.aether_bin, os.X_OK) or not args.endpoints or not args.aether_state:
            raise SystemExit("WARP mode requires an Aether binary, --endpoints and --aether-state.")
        if args.aether_port is None:
            args.aether_port = 2408 if args.aether_mode == "wireguard" else 443
    session = Session()
    session.start(discovery(args, authority, session))
    session.start(session.maintain())
    try:
        async with await asyncio.start_server(
            lambda reader, writer: socks_client(reader, writer, session), "127.0.0.1", args.socks_port
        ) as listener:
            print(f"SOCKS5 listening on 127.0.0.1:{args.socks_port}", flush=True)
            await listener.serve_forever()
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    remote = modes.add_parser("gateway")
    remote.add_argument("--bind", default="127.0.0.1")
    remote.add_argument("--port", type=int, default=8443)
    remote.add_argument("--origin-port", type=int, choices=range(1, 65536), metavar="PORT", default=8880)
    remote.add_argument("--path", default="/bond")
    remote.add_argument("--cert")
    remote.add_argument("--key")
    remote.add_argument("--allow-private-destinations", action="store_true")
    local = modes.add_parser("client")
    local.add_argument("--url", required=True)
    local.add_argument("--socks-port", type=int, default=1080)
    local.add_argument("--endpoints")
    local.add_argument("--ca-file")
    local.add_argument("--aether-bin")
    local.add_argument("--aether-state")
    local.add_argument("--aether-mode", choices=["masque", "wireguard"], default="masque")
    local.add_argument("--aether-port", type=int, choices=range(1, 65536), metavar="1..65535")
    local.add_argument("--aether-transport", choices=["h2", "h3"], default="h2")
    local.add_argument("--probe-rate", type=int, default=10, choices=range(1, 51), metavar="1..50")
    for mode in (remote, local):
        mode.add_argument("--max-paths", type=int, default=8, choices=range(1, 501), metavar="1..500")
    args = parser.parse_args()
    args.secret = token()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(gateway(args) if args.mode == "gateway" else client(args))


if __name__ == "__main__":
    main()
