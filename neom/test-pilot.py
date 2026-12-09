"""Local integration checks with the real Rust client and a simulated Aether SOCKS hop."""
import asyncio
import hashlib
import os
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from websockets.asyncio import server as websocket_server

BASE = Path(__file__).resolve().parent
TOKEN = "local-test-token-000000000000000000000000"
PAYLOAD = bytes(range(256)) * 32768


async def aether_mock():
    # The fake Aether process listens locally and accepts only the test's localhost gateway.
    sys.path.insert(0, str(BASE))
    from mock import forward
    Path("mock.pid").write_text(str(os.getpid()))
    port = int(os.environ["AETHER_SOCKS"].rsplit(":", 1)[1])
    async with await asyncio.start_server(forward, "127.0.0.1", port) as server:
        await server.serve_forever()


async def echo(reader, writer):
    try:
        digest = hashlib.sha256()
        while data := await reader.read(65536):
            digest.update(data)
        writer.write(digest.digest())
        writer.write(PAYLOAD)
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def stop(process):
    if process.returncode is None:
        process.terminate()
        await process.wait()


async def wait_for_log(file, marker, process, seconds=35):
    async with asyncio.timeout(seconds):
        while marker not in file.read_text():
            if process.returncode is not None:
                raise RuntimeError(file.read_text())
            await asyncio.sleep(0.1)


async def check(binary, paths, induce_gap=False):
    import gateway

    before_gap = None
    recovered_in = None
    used = set()
    original_send = gateway.Pool.send
    select_lane = gateway.Pool.select_lane

    def observe_lane(pool, is_data):
        lane = select_lane(pool, is_data)
        if is_data:
            used.add(lane)
        return lane

    async def observe_send(pool, message, urgent=False):
        nonlocal before_gap, recovered_in
        kind, _, sequence = gateway.HEADER.unpack_from(message)
        if induce_gap and kind == gateway.DATA and sequence == 0:
            if before_gap is None:
                before_gap = time.monotonic()
                return
            if recovered_in is None and urgent:
                recovered_in = time.monotonic() - before_gap
        await original_send(pool, message, urgent)

    if induce_gap:
        gateway.Pool.send = observe_send
        gateway.Pool.select_lane = observe_lane
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        certificate = root / "cert"
        key = root / "key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:localhost", "-keyout", str(key),
                        "-out", str(certificate)], check=True, capture_output=True)
        (root / "peers").write_text("\n".join(f"162.159.199.{i}" for i in range(1, paths + 1)) + "\n")
        relay = root / "mock"
        relay.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{Path(__file__).resolve()}'\n")
        relay.chmod(0o700)
        async with await asyncio.start_server(echo, "127.0.0.1", 0) as origin:
            origin_port = origin.sockets[0].getsockname()[1]
            gateway_port = 0
            real_serve = websocket_server.serve

            def observe_serve(*args, **kwargs):
                class ServerContext:
                    def __init__(self):
                        self.resource = real_serve(*args, **kwargs)

                    async def __aenter__(self):
                        nonlocal gateway_port
                        service = await self.resource.__aenter__()
                        gateway_port = service.sockets[0].getsockname()[1]
                        return service

                    async def __aexit__(self, *error):
                        return await self.resource.__aexit__(*error)
                return ServerContext()

            gateway.serve = observe_serve
            args = type("GatewayArgs", (), dict(secret=TOKEN, path="/bond", allow_private_destinations=False,
                        origin_port=origin_port, bind="127.0.0.1", port=0, cert=certificate,
                        key=key, max_paths=32))()
            gateway_task = asyncio.create_task(gateway.gateway(args))
            log_file = root / "client.log"
            try:
                async with asyncio.timeout(3):
                    while not gateway_port:
                        await asyncio.sleep(0.05)
                with log_file.open("w") as output:
                    process = await asyncio.create_subprocess_exec(
                        str(binary), "client", "--url", f"wss://localhost:{gateway_port}/bond",
                        "--listen-ip", "127.0.0.1", "--socks-port", "0", "--max-paths", str(paths),
                        "--probe-rate", "50", "--aether-transport", "h3", "--aether-bin", str(relay),
                        "--aether-state", str(root / "state"), "--endpoints", str(root / "peers"),
                        "--ca-file", str(certificate), env=dict(os.environ, BOND_TOKEN=TOKEN),
                        stdout=output, stderr=output)
                try:
                    await wait_for_log(log_file, f"active={paths} ipv4=", process)
                    port = int(log_file.read_text().splitlines()[0].rsplit(":", 1)[1])
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    async with asyncio.timeout(16):
                        for i in range(0, len(PAYLOAD), 65536):
                            writer.write(PAYLOAD[i:i + 65536])
                            await writer.drain()
                            if i == 524288 and not induce_gap:
                                peer = sorted((root / "state").glob("**/mock.pid"))[0]
                                os.kill(int(peer.read_text()), signal.SIGTERM)
                            await asyncio.sleep(0.003)
                        writer.write_eof()
                        assert await reader.readexactly(32) == hashlib.sha256(PAYLOAD).digest()
                        assert await reader.readexactly(len(PAYLOAD)) == PAYLOAD
                        writer.close()
                        await writer.wait_closed()
                    if induce_gap:
                        assert len(used) >= 2, len(used)
                        assert recovered_in is not None and recovered_in < 0.9, recovered_in
                        print(f"One flow used {len(used)} lanes; dropped head recovered in {recovered_in * 1000:.0f} ms")
                    else:
                        print(f"{paths} simulated paths, 8 MiB each way in order with one path cut: OK")
                except BaseException:
                    print(log_file.read_text(), file=sys.stderr)
                    raise
                finally:
                    await stop(process)
            finally:
                gateway.serve = real_serve
                gateway.Pool.send = original_send
                gateway.Pool.select_lane = select_lane
                gateway_task.cancel()
                await asyncio.gather(gateway_task, return_exceptions=True)


if __name__ == "__main__":
    if "AETHER_SOCKS" in os.environ:
        asyncio.run(aether_mock())
    else:
        asyncio.run(check(Path(sys.argv[1]).resolve(), int(sys.argv[2]), '--gap' in sys.argv[3:]))
