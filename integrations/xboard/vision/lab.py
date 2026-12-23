#!/usr/bin/env python3
"""Ephemeral Shadowrocket Vision interoperability test. No general Internet exit."""
import argparse
import asyncio
import base64
import hashlib
import http.server
import ipaddress
import itertools
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import zipfile

CONNECTIONS = itertools.count(1)
LOCAL = "127.0.0.1"
TEST_IP = "198.51.100.7"
ZIP_NAME = "XrayQ-linux-64.zip"


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise SystemExit("Release download requires HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, limit):
    with urllib.request.build_opener(HTTPSRedirect()).open(url, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise SystemExit("Release asset too large")
    return data


def binary(directory, supplied, owner=None):
    if supplied:
        return Path(supplied).resolve(strict=True)
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Run this on the Linux x86_64 VPS itself. --address only changes the subscription. "
                         "On other supported platforms pass --binary /path/to/xrayq.")
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?", owner or ""):
        raise SystemExit("Supply --owner with a trusted GitHub owner or --binary with a local XrayQ executable")
    url = f"https://github.com/{owner}/XrayQ/releases/latest/download/{ZIP_NAME}"
    print("Downloading the latest stable XrayQ linux-amd64 for this run only", flush=True)
    checksum = download(url + ".sha256", 1024)
    match = re.fullmatch(rb"([0-9a-fA-F]{64})[ \t]+" + re.escape(ZIP_NAME.encode()) + rb"\r?\n?", checksum)
    if not match:
        raise SystemExit("Invalid release checksum file")
    data = download(url, 64 << 20)
    if hashlib.sha256(data).hexdigest() != match[1].decode().lower():
        raise SystemExit("Unexpected package checksum")
    archive = directory / "package.zip"
    archive.write_bytes(data)
    exe = directory / "xrayq"
    with zipfile.ZipFile(archive) as package:
        exe.write_bytes(package.read("xrayq"))
    exe.chmod(0o700)
    return exe


def subscription(address, identity, name, public, short_id):
    account = base64.b64encode(f"auto:{identity}@{address}".encode()).decode()
    rows = []
    for i, fp in enumerate(["", "chrome", "safari"]):
        args = dict(tfo=1, remark=f"Q-0{i}-{fp or 'no-fp'}", tls=1, xtls=2,
                    sni=name, pbk=public, sid=short_id)
        if fp:
            args["fp"] = fp
        rows.append("vless://" + account + "?" + urllib.parse.urlencode(args))
    return base64.b64encode(("\r\n".join(rows) + "\r\n").encode())


class Fields:
    def __init__(self, data):
        self.data = memoryview(data)

    def take(self, n):
        if n > len(self.data):
            raise ValueError()
        value, self.data = self.data[:n], self.data[n:]
        return value

    def number(self, size=2):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size=2):
        return self.take(self.number(size))


def non_grease(value):
    return value >> 8 != value & 255 or value & 15 != 10


def ids(data):
    items, result = Fields(data), []
    while items.data:
        value = items.number()
        if non_grease(value):
            result.append(value)
    return result


def summarize(data, expected_name):
    """Keep only public parameter IDs. Skip random values, session IDs and key material."""
    hello = Fields(data)
    hello.take(34)
    hello.vector(1)
    ciphers = ids(hello.vector())
    hello.vector(1)
    extensions = Fields(hello.vector())
    matched = False
    types, curves, shares, signatures = [], [], [], []
    while extensions.data:
        typ, field = extensions.number(), Fields(extensions.vector())
        if non_grease(typ) and typ not in (21, 41, 42, 44):
            types.append(typ)
        if typ == 0:
            names = Fields(field.vector())
            matched = names.number(1) == 0 and bytes(names.vector()) == expected_name.encode()
        elif typ == 10:
            curves = ids(field.vector())
        elif typ == 13:
            signatures = ids(field.vector())
        elif typ == 51:
            keys = Fields(field.vector())
            while keys.data:
                group = keys.number()
                keys.vector()
                if non_grease(group):
                    shares.append(group)
    if not matched:
        raise ValueError()
    # Some clients permute extensions. The tag compares a subset of offers,
    # never an exact browser version or the server's negotiated key exchange.
    public = json.dumps([ciphers, sorted(types), curves, shares, signatures])
    tag = hashlib.sha256(public.encode()).hexdigest()[:12]
    return f"HELLO tag={tag} groups={curves} key_share={shares}"


def server_summary(data):
    """Inspect only the public TLS 1.3 ServerHello, without logging key bytes."""
    hello = Fields(data)
    hello.take(34)
    hello.vector(1)
    hello.take(3)
    extensions = Fields(hello.vector())
    if hello.data:
        raise ValueError()
    version, group = None, None
    while extensions.data:
        typ, field = extensions.number(), Fields(extensions.vector())
        if typ == 43:
            version = field.number()
        elif typ == 51:
            group = field.number()
            # A HelloRetryRequest only requests a group. It has no server share.
            if not field.data:
                return "HELLO_RETRY_REQUEST"
            if not field.vector() or field.data:
                raise ValueError()
    if version != 0x0304 or group is None:
        raise ValueError()
    return f"SERVER_HELLO selected_group={group}"


class ServerObserver:
    """Best effort. Forward bytes even if the first handshake cannot be parsed."""

    def __init__(self):
        self.records = bytearray()
        self.message = bytearray()

    def feed(self, chunk):
        self.records.extend(chunk)
        while len(self.records) >= 5:
            size = int.from_bytes(self.records[3:5], "big")
            if self.records[0] != 22 or not 0 < size <= 16384 or len(self.message) + size > 65536:
                raise ValueError()
            if len(self.records) < 5 + size:
                return None
            self.message.extend(self.records[5:5 + size])
            del self.records[:5 + size]
            if self.message[0] != 2:
                raise ValueError()
            if len(self.message) >= 4:
                end = 4 + int.from_bytes(self.message[1:4], "big")
                if len(self.message) >= end:
                    return server_summary(self.message[4:end])
        return None


async def read_hello(reader, first, name):
    records, message = bytearray(), bytearray()
    for _ in range(12):
        header = first + await reader.readexactly(4)
        size = int.from_bytes(header[3:], "big")
        if first != b"\x16" or not 0 < size <= 16384 or len(message) + size > 65536:
            raise ValueError()
        payload = await reader.readexactly(size)
        records.extend(header + payload)
        message.extend(payload)
        if message[0] != 1:
            raise ValueError()
        if len(message) >= 4:
            length = int.from_bytes(message[1:4], "big")
            if len(message) >= 4 + length:
                return records, summarize(message[4:4 + length], name)
        first = await reader.readexactly(1)
    raise ValueError()


def note(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


async def handle(reader, writer, token, feed, name, port):
    backend = None
    try:
        first = await reader.readexactly(1)
        if first == b"G":
            req = first + await reader.readuntil(b"\r\n\r\n")
            fields = req.split(b"\r\n", 1)[0].split()
            if len(fields) == 3 and fields[0] == b"GET" and secrets.compare_digest(fields[1], b"/" + token.encode()):
                headers = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(feed)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                writer.write(headers.encode() + feed)
                await writer.drain()
                note("TEST SUBSCRIPTION downloaded")
            return
        if first != b"\x16":
            return
        raw, summary = await read_hello(reader, first, name)
        connection = next(CONNECTIONS)
        note(f"{summary} conn={connection}")
        upstream, backend = await asyncio.open_connection(LOCAL, port)
        backend.write(raw)
        await backend.drain()

        async def copy(src, dest, observer=None):
            while True:
                chunk = await src.read(32768)
                if not chunk:
                    dest.write_eof()
                    return
                dest.write(chunk)
                await dest.drain()
                if observer is not None:
                    try:
                        result = observer.feed(chunk)
                    except ValueError:
                        result = "SERVER_HELLO unavailable"
                    if result:
                        note(f"{result} conn={connection}")
                        observer = None

        transfers = [asyncio.create_task(copy(reader, backend)), asyncio.create_task(copy(upstream, writer, ServerObserver()))]
        try:
            await asyncio.gather(*transfers)
        finally:
            for task in transfers:
                task.cancel()
            await asyncio.gather(*transfers, return_exceptions=True)
    finally:
        if backend:
            backend.close()
        writer.close()


class LocalAPI(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body):
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.server.fixture is None:
            if self.path.split("?")[0] != "/vision":
                self.send_error(404)
                return
            self.reply(b"XrayQ Vision test OK\n")
            run = urllib.parse.urlsplit(self.path).query
            suffix = f" {run}" if run in {f"run={i}" for i in range(1, 10)} else ""
            note("OK fixed test page received through Vision" + suffix)
            return
        url = urllib.parse.urlsplit(self.path)
        endpoint = url.path.rsplit("/", 1)[-1]
        if urllib.parse.parse_qs(url.query).get("token") != [self.server.token] or endpoint not in self.server.fixture:
            self.send_error(403)
            return
        self.reply(json.dumps(self.server.fixture[endpoint]).encode())

    def do_POST(self):
        if self.server.fixture is None:
            self.send_error(405)
            return
        self.reply(b'{"data":true}')


def loopback(fixture=None, token=None):
    server = http.server.ThreadingHTTPServer((LOCAL, 0), LocalAPI)
    server.fixture, server.token = fixture, token
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def tls_target(directory, name):
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=" + name, "-keyout", str(key), "-out", str(cert)],
                   check=True, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])
    context.load_cert_chain(cert, key)
    class Target(http.server.BaseHTTPRequestHandler):
        def handle(self):
            self.connection.settimeout(5)
            try:
                with context.wrap_socket(self.connection, server_side=True) as secure:
                    secure.recv(1)
            except OSError:
                pass

    server = http.server.ThreadingHTTPServer((LOCAL, 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def server_config(directory, api_port, api_token, origin_port):
    def write(file, data):
        path = directory / file
        path.write_text(json.dumps(data))
        return str(path)

    # Only TCP to one reserved test IP is accepted. Even that outbound has
    # a fixed numeric redirect plus a final dial whitelist. No DNS or Internet exit.
    routes = {"rules": [
        {"type": "field", "network": "tcp", "ip": [TEST_IP], "port": 80, "outboundTag": "test"},
        {"type": "field", "network": "tcp,udp", "outboundTag": "deny"}]}
    out = [{"protocol": "blackhole", "tag": "deny"},
           {"protocol": "freedom", "tag": "test", "settings": {
               "redirect": f"{LOCAL}:{origin_port}",
               "finalRules": [{"action": "allow", "network": "tcp", "ip": [LOCAL], "port": origin_port},
                              {"action": "block"}]}}]
    node = {"PanelType": "Xboard", "ApiConfig": {"NodeID": 1, "NodeType": "Vless",
            "ApiHost": f"http://{LOCAL}:{api_port}", "ApiKey": api_token},
            "ControllerConfig": {"ListenIP": LOCAL, "DisableSniffing": True,
                                 "RequireREALITY": True, "DisableLocalREALITYConfig": True}}
    return write("config.json", {"Nodes": [node], "Log": {"Level": "none"},
                 "OutboundConfigPath": write("out.json", out), "RouteConfigPath": write("route.json", routes)})


async def serve(args, directory, exe):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(sig, stop.set)
    token, api_token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    name = secrets.token_hex(12) + ".example.org"
    identity, sid = str(uuid.uuid4()), secrets.token_hex(8)
    pair = subprocess.check_output([str(exe), "x25519"], text=True).splitlines()
    private, public = [row.split(": ", 1)[1] for row in pair]
    feed = subscription(f"{args.address}:{args.port}", identity, name, public, sid)
    test = loopback()
    target = tls_target(directory, name)
    port = free_port()
    panel = loopback({"config": {"protocol": "vless", "network": "tcp", "server_port": port, "tls": 2,
                      "flow": "xtls-rprx-vision", "tls_settings": {"server_name": name,
                      "private_key": private, "short_id": sid, "dest": LOCAL, "server_port": target.server_port}},
                      "user": {"users": [{"id": 1, "uuid": identity}]}, "alivelist": {"alive": {}}}, api_token)
    cfg = server_config(directory, panel.server_port, api_token, test.server_port)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("XRAY", "xray"))}
    # The downloaded executable already occupies directory/xrayq.
    env["XDG_STATE_HOME"] = str(directory / "state")
    env["NO_PROXY"] = env["no_proxy"] = LOCAL
    proc = subprocess.Popen([str(exe), "-c", cfg], cwd=directory, env=env,
                            stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise SystemExit("Test node failed to start")
            try:
                with socket.create_connection((LOCAL, port), timeout=.2):
                    break
            except OSError:
                await asyncio.sleep(.05)
        else:
            raise SystemExit("Test node startup timeout")
        slots = asyncio.Semaphore(32)

        async def accept(reader, writer):
            if slots.locked():
                writer.close()
                return
            async with slots:
                try:
                    await asyncio.wait_for(handle(reader, writer, token, feed, name, port), 20)
                except (ValueError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                    writer.close()

        listener = await asyncio.start_server(accept, args.bind, args.port, limit=16384)
        async with listener:
            print(f"Temporary test subscription (private): http://{args.address}:{args.port}/{token}", flush=True)
            print(f"Select one node, reconnect, then visit http://{TEST_IP}/vision (HTTP only).", flush=True)
            print(f"Stops in {args.minutes} minutes. Ctrl+C to finish.", flush=True)
            end = time.monotonic() + args.minutes * 60
            while not stop.is_set() and time.monotonic() < end and proc.poll() is None:
                await asyncio.sleep(.5)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for server in (panel, target, test):
            server.server_close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", type=ipaddress.IPv4Address, required=True, help="advertised VPS IPv4")
    parser.add_argument("--bind", type=ipaddress.IPv4Address, default=LOCAL)
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--minutes", type=int, default=15)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", help="trusted local XrayQ executable")
    source.add_argument("--owner", help="trusted owner of the XrayQ repository for a linux-amd64 release")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or not 1 <= args.minutes <= 60:
        parser.error("choose a high port and a duration of 1 to 60 minutes")
    args.bind = str(args.bind)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("Use an unprivileged account for this temporary service. No sudo is needed.", flush=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="q-vision-") as temp:
        directory = Path(temp)
        try:
            asyncio.run(serve(args, directory, binary(directory, args.binary, args.owner)))
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
