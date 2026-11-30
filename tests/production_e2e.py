"""Real server protocol regressions. Run in the isolated container via scripts/test-containers.sh."""
import base64
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import socket
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import uuid

BIN = pathlib.Path(os.environ["RUSTDESK_TEST_BIN_DIR"]).resolve()
HOST = socket.gethostbyname(socket.gethostname())
LICENSE = "container-test-license"
JWT_SECRET = "container-test-jwt-key"


def wait_for(predicate, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.05)
    raise AssertionError("condition did not become true before the deadline")


def varint(value):
    data = bytearray()
    while value > 127:
        data.append((value & 127) | 128)
        value >>= 7
    data.append(value)
    return bytes(data)


def field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint(number << 3 | 2) + varint(len(value)) + value


def decode(data):
    position = 0
    values = {}

    def integer():
        nonlocal position
        result = shift = 0
        while True:
            byte = data[position]
            position += 1
            result |= (byte & 127) << shift
            if byte < 128:
                return result
            shift += 7

    while position < len(data):
        tag = integer()
        if tag & 7 == 0:
            value = integer()
        elif tag & 7 == 2:
            length = integer()
            value = data[position:position + length]
            position += length
        else:
            raise AssertionError(f"unexpected protobuf wire type: {tag & 7}")
        values[tag >> 3] = value
    return values


def frame_header(length):
    count = 1 if length <= 63 else 2 if length <= 16383 else 3 if length <= 4194303 else 4
    return ((length << 2) | count - 1).to_bytes(count, "little")


def receive(sock, size):
    output = bytearray()
    while len(output) < size:
        part = sock.recv(size - len(output))
        if not part:
            raise EOFError("connection closed before the complete message")
        output.extend(part)
    return bytes(output)


def send_frame(sock, payload):
    sock.sendall(frame_header(len(payload)) + payload)


def receive_frame(sock):
    first = receive(sock, 1)
    count = (first[0] & 3) + 1
    length = int.from_bytes(first + receive(sock, count - 1), "little") >> 2
    return receive(sock, length)


class WebSocket:
    def __init__(self, server, headers=""):
        self.socket = socket.create_connection((server.host, server.port + 2), timeout=5)
        nonce = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall((f"GET / HTTP/1.1\r\nHost: {server.host}\r\nUpgrade: websocket\r\n"
                             f"Connection: Upgrade\r\nSec-WebSocket-Key: {nonce}\r\n"
                             f"Sec-WebSocket-Version: 13\r\n{headers}\r\n").encode())
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            response.extend(receive(self.socket, 1))
        assert response.startswith(b"HTTP/1.1 101"), response
        expected = base64.b64encode(hashlib.sha1((nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        assert expected.lower() in response.lower()

    def send(self, payload):
        length = len(payload)
        header = bytes([length | 128]) if length < 126 else b"\xfe" + struct.pack("!H", length) if length < 65536 else b"\xff" + struct.pack("!Q", length)
        mask = os.urandom(4)
        self.socket.sendall(b"\x82" + header + mask + bytes(value ^ mask[index % 4] for index, value in enumerate(payload)))

    def recv(self):
        head = receive(self.socket, 2)
        if head[0] != 0x82:
            raise EOFError(f"expected binary websocket message, got {head!r}")
        length = head[1] & 127
        if length == 126:
            length = struct.unpack("!H", receive(self.socket, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", receive(self.socket, 8))[0]
        return receive(self.socket, length)

    def close(self):
        self.socket.close()


def jwt(expiry=3600, secret=JWT_SECRET):
    encode = lambda data: base64.urlsafe_b64encode(data).rstrip(b"=")
    header = encode(b'{"alg":"HS256","typ":"JWT"}')
    body = encode(json.dumps({"user_id": 1, "exp": int(time.time()) + expiry}).encode())
    message = header + b"." + body
    return (message + b"." + encode(hmac.digest(secret.encode(), message, "sha256"))).decode()


def port_group():
    while True:
        reserved = []
        try:
            with socket.socket() as candidate:
                candidate.bind(("0.0.0.0", 0))
                base = candidate.getsockname()[1]
            if not 1024 < base < 65530:
                continue
            for port in range(base - 2, base + 3):
                candidate = socket.socket()
                reserved.append(candidate)
                candidate.bind(("0.0.0.0", port))
            return base
        except OSError:
            pass
        finally:
            for candidate in reserved:
                candidate.close()


class Server:
    def __init__(self, kind, directory, args=(), environment=None, key=LICENSE, files=None):
        self.kind, self.directory = kind, pathlib.Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        for name, content in (files or {}).items():
            (self.directory / name).write_text(content)
        self.host, self.port = HOST, port_group()
        removed = {"PORT", "BIND", "KEY", "DB_URL", "DATABASE_URL", "MUST_LOGIN", "TEST_HBBS", "MAX_MESSAGE_KB",
                   "LIMIT_SPEED", "TOTAL_BANDWIDTH", "SINGLE_BANDWIDTH", "DOWNGRADE_START_CHECK", "DOWNGRADE_THRESHOLD"}
        env = {name: value for name, value in os.environ.items()
               if not name.upper().replace("-", "_").startswith(("RD_", "RUSTDESK_API_"))
               and name.upper().replace("-", "_") not in removed}
        env.update(DB_URL=str(self.directory / "peers.sqlite3"), TEST_HBBS="no", XDG_CONFIG_HOME=str(self.directory / "config"),
                   HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", NO_PROXY=f"localhost,127.0.0.1,{HOST}")
        env.update(environment or {})
        command = [str(BIN / kind)]
        if "--bind" not in args:
            command.extend(["--bind", self.host])
        if "--port" not in args:
            command.extend(["--port", str(self.port)])
        if key is not None:
            command.extend(["--key", key])
        command.extend(args)
        self.log = (self.directory / "server.log").open("wb")
        self.process = subprocess.Popen(command, cwd=self.directory, env=env, stdout=self.log, stderr=subprocess.STDOUT)

    def ready(self):
        def listening():
            if self.process.poll() is not None:
                raise AssertionError(self.output())
            try:
                with self.tcp():
                    return True
            except OSError:
                return False
        wait_for(listening)
        return self

    def tcp(self, offset=0):
        return socket.create_connection((self.host, self.port + offset), timeout=5)

    def console(self, command):
        port = self.port - 1 if self.kind == "hbbs" else self.port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(command.encode())
            output = bytearray()
            while True:
                block = client.recv(4096)
                if not block:
                    return output.decode()
                output.extend(block)

    def output(self):
        if not self.log.closed:
            self.log.flush()
        return (self.directory / "server.log").read_text(errors="replace")

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise AssertionError("server did not stop gracefully")
        self.log.close()


class Api:
    def __init__(self, directory, tls=False):
        self.requests = []
        self.lock = threading.Lock()
        self.config = {}
        self.relays = []
        self.disabled = []
        self.secret = "rotated-container-node-secret"
        self.post_status, self.post_code = 200, 0
        self.get_status, self.get_code = 200, 0
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, post):
                payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                with api.lock:
                    api.requests.append((self.path, {key.lower(): value for key, value in self.headers.items()}, payload))
                status, code = (api.post_status, api.post_code) if post else (api.get_status, api.get_code)
                if self.path.startswith("/api/node/config"):
                    data = {"config": json.dumps(api.config)}
                elif self.path.startswith("/api/node/relays"):
                    data = {"relays": api.relays, "disabled": api.disabled}
                elif self.path.startswith("/api/node/secret"):
                    data = {"secret": api.secret}
                else:
                    data = {}
                body = json.dumps({"code": code, "data": data}).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.answer(True)

            def do_GET(self):
                self.answer(False)

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.cert = pathlib.Path(directory) / "test-ca.pem"
        if tls:
            key = pathlib.Path(directory) / "test-ca.key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", str(key), "-out", str(self.cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            leaf_key, leaf_request, leaf_cert = [pathlib.Path(directory) / name for name in ("server.key", "server.csr", "server.pem")]
            extensions = pathlib.Path(directory) / "server.ext"
            extensions.write_text("subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
            subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                            "-keyout", str(leaf_key), "-out", str(leaf_request)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "x509", "-req", "-in", str(leaf_request), "-CA", str(self.cert), "-CAkey", str(key),
                            "-CAcreateserial", "-days", "1", "-extfile", str(extensions), "-out", str(leaf_cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(leaf_cert, leaf_key)
            self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        self.url = f"{'https' if tls else 'http'}://localhost:{self.http.server_port}"
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()

    def calls(self, endpoint):
        with self.lock:
            return [record for record in self.requests if record[0].startswith(endpoint)]

    def environment(self):
        return {"RD_API_SERVER": self.url + "/", "RD_NODE_ADDR": "8.8.8.8", "RD_NODE_LAN_ADDR": "10.20.30.40",
                "RD_NODE_KEY": "container-node-key", "RD_NODE_SECRET": "initial-container-node-secret"}

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join()


class ProductionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="rustdesk-e2e-")
        self.directory = pathlib.Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.servers = []

    def tearDown(self):
        artifacts = os.environ.get("RUSTDESK_TEST_ARTIFACTS")
        if artifacts:
            output = pathlib.Path(artifacts) / self._testMethodName
            output.mkdir(parents=True, exist_ok=True)
            for index, server in enumerate(self.servers):
                text = server.output().replace("initial-container-node-secret", "[test-secret]").replace("rotated-container-node-secret", "[test-secret]")
                (output / f"{server.kind}-{index}.log").write_text(text)

    def server(self, kind, **kwargs):
        server = Server(kind, self.directory / f"{kind}-{len(self.servers)}", **kwargs)
        self.servers.append(server)
        self.addCleanup(server.stop)
        return server.ready()

    def api(self, tls=False):
        api = Api(self.directory, tls=tls)
        self.addCleanup(api.close)
        return api

    def udp(self):
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind((HOST, 0))
        client.settimeout(4)
        self.addCleanup(client.close)
        return client

    def exchange_udp(self, server, message, client=None):
        client = client or self.udp()
        client.sendto(message, (server.host, server.port))
        return decode(client.recvfrom(65536)[0])

    def register(self, server, peer="peer-123456", client=None, websocket=None):
        body = field(1, peer) + field(2, "container-peer-uuid") + field(3, bytes([7]) * 32)
        if websocket:
            websocket.send(field(15, body))
            response = decode(websocket.recv())
        else:
            response = self.exchange_udp(server, field(15, body), client)
        self.assertEqual(decode(response[16]).get(1, 0), 0)
        return peer

    def test_versions_and_invalid_startup_arguments(self):
        for kind in ("hbbs", "hbbr"):
            with self.subTest(kind=kind):
                result = subprocess.run([str(BIN / kind), "--version"], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0)
                self.assertIn(b"1.1.", result.stdout)
                for args in (("--port", "65534"), ("--bind", "bad-address"), ("--port", "not-a-number")):
                    server = Server(kind, self.directory / (kind + args[-1]), args=args)
                    self.addCleanup(server.stop)
                    self.assertNotEqual(server.process.wait(timeout=5), 0)
                    self.assertNotIn("panicked", server.output())

    def test_must_login_requires_a_signing_secret(self):
        server = Server("hbbs", self.directory / "missing-jwt", args=("--must-login", "Y"))
        self.addCleanup(server.stop)
        self.assertNotEqual(server.process.wait(timeout=5), 0)
        self.assertIn("requires a non-empty RUSTDESK_API_JWT_KEY", server.output())

    def test_signing_keys_survive_restart_and_public_recovery(self):
        server = self.server("hbbs", key=None)
        private = (server.directory / "id_ed25519").read_bytes()
        public = (server.directory / "id_ed25519.pub").read_bytes()
        self.assertEqual((server.directory / "id_ed25519").stat().st_mode & 0o777, 0o600)
        server.stop()
        (server.directory / "id_ed25519.pub").unlink()
        restarted = Server("hbbs", server.directory, key=None)
        self.addCleanup(restarted.stop)
        restarted.ready()
        self.assertEqual((server.directory / "id_ed25519").read_bytes(), private)
        self.assertEqual((server.directory / "id_ed25519.pub").read_bytes(), public)

    def test_udp_registration_and_database_persistence(self):
        server = self.server("hbbs")
        client = self.udp()
        response = self.exchange_udp(server, field(6, field(1, "peer-123456")), client)
        self.assertEqual(decode(response[7]).get(2), 1)
        self.register(server, client=client)
        response = self.exchange_udp(server, field(6, field(1, "peer-123456")), client)
        self.assertEqual(decode(response[7]).get(2, 0), 0)
        server.stop()
        with sqlite3.connect(server.directory / "peers.sqlite3") as db:
            row = db.execute("select id, uuid, pk from peer").fetchone()
        self.assertEqual(row, ("peer-123456", b"container-peer-uuid", bytes([7]) * 32))
        restarted = Server("hbbs", server.directory)
        self.addCleanup(restarted.stop)
        restarted.ready()
        self.register(restarted)
        with sqlite3.connect(server.directory / "peers.sqlite3") as db:
            self.assertEqual(db.execute("select count(*) from peer").fetchone()[0], 1)

    def test_registration_rejects_uuid_change_and_invalid_ids(self):
        server = self.server("hbbs")
        self.register(server)
        response = self.exchange_udp(server, field(15, field(1, "peer-123456") + field(2, "other-uuid") + field(3, bytes([8]) * 32)))
        self.assertNotEqual(decode(response[16]).get(1, 0), 0)
        for peer, material in (("short", True), ("x" * 254, True), ("peer-without-key", False)):
            body = field(1, peer) + (field(2, "uuid") + field(3, b"key") if material else b"")
            response = self.exchange_udp(server, field(15, body))
            self.assertNotEqual(decode(response[16]).get(1, 0), 0)

    def test_udp_punch_enforces_license_and_jwt_and_still_forwards(self):
        server = self.server("hbbs", args=("--must-login", "Y"), environment={"RUSTDESK_API_JWT_KEY": JWT_SECRET})
        target = self.udp()
        peer = self.register(server, client=target)
        cases = (("wrong", jwt(), 3, b""), (LICENSE, "", 0, b"login"),
                 (LICENSE, jwt(-60), 0, b"Token error"), (LICENSE, jwt(secret="wrong"), 0, b"Token error"))
        for license_value, token, failure, text in cases:
            with self.subTest(failure=text or failure):
                response = self.exchange_udp(server, field(8, field(1, peer) + field(3, license_value) + field(5, token)))
                body = decode(response[11])
                self.assertEqual(body.get(3, 0), failure)
                if text:
                    self.assertIn(text, body[7])
        sender = self.udp()
        sender.sendto(field(8, field(1, peer) + field(3, LICENSE) + field(5, jwt())), (server.host, server.port))
        message = decode(target.recvfrom(65536)[0])
        self.assertTrue(9 in message or 12 in message, message)

    def test_tcp_nat_response_and_registration(self):
        server = self.server("hbbs")
        with server.tcp(-1) as client:
            send_frame(client, field(20, b""))
            response = decode(receive_frame(client))
            self.assertEqual(decode(response[21])[1], client.getsockname()[1])
        with server.tcp() as client:
            send_frame(client, field(6, field(1, "tcp-peer-123")))
            self.assertIn(7, decode(receive_frame(client)))

    def test_tcp_punch_replies_preserve_pending_connection_correlation(self):
        server = self.server("hbbs")
        target = self.udp()
        peer = self.register(server, client=target)
        for reply_type in (13, 10):
            with self.subTest(reply_type=reply_type), server.tcp() as requester:
                send_frame(requester, field(8, field(1, peer) + field(3, LICENSE)))
                forwarded = decode(target.recvfrom(65536)[0])
                inner = decode(forwarded.get(12, forwarded.get(9)))
                correlation = inner[1]
                if reply_type == 13:
                    body = field(1, correlation) + field(2, b"local-endpoint") + field(4, peer)
                else:
                    body = field(1, correlation) + field(2, peer) + field(4, 2)
                with server.tcp() as reply:
                    send_frame(reply, field(reply_type, body))
                response = decode(decode(receive_frame(requester))[11])
                self.assertTrue(response.get(1))
                if reply_type == 13:
                    self.assertEqual(response[1], b"local-endpoint")

    def test_relay_request_forwarding_strips_controls_and_routes_the_response(self):
        server = self.server("hbbs", args=("--must-login", "Y"), environment={"RUSTDESK_API_JWT_KEY": JWT_SECRET})
        target = WebSocket(server)
        self.addCleanup(target.close)
        peer = self.register(server, websocket=target)
        identifier = str(uuid.uuid4())
        with server.tcp() as requester:
            request = field(1, peer) + field(2, identifier) + field(6, LICENSE) + field(8, jwt())
            request += field(9, field(1, 123)) + field(10, field(1, "untrusted-audit-reference"))
            send_frame(requester, field(18, request))
            forwarded = decode(decode(target.recv())[18])
            self.assertEqual(forwarded[2], identifier.encode())
            for removed in (8, 9, 10):
                self.assertNotIn(removed, forwarded)
            target.send(field(19, field(1, forwarded[3]) + field(2, identifier) + field(3, "relay.example:21117") + field(4, peer)))
            response = decode(decode(receive_frame(requester))[19])
            self.assertEqual(response[2], identifier.encode())
            self.assertNotIn(1, response)
        for identifier in ("", "non-ascii-\u00e9", "x" * 256):
            with server.tcp() as requester:
                send_frame(requester, field(18, field(1, peer) + field(2, identifier) + field(6, LICENSE) + field(8, jwt())))
                self.assertEqual(requester.recv(1), b"")

    def test_serial_updates_remain_available_on_udp_and_tcp(self):
        server = self.server("hbbs", args=("--serial", "5", "--rendezvous-servers", "127.0.0.1:21116"))
        client = self.udp()
        client.sendto(field(6, field(1, "serial-peer-123")), (server.host, server.port))
        responses = [decode(client.recvfrom(65536)[0]), decode(client.recvfrom(65536)[0])]
        update = next(value[14] for value in responses if 14 in value)
        self.assertEqual(decode(update)[1], 5)
        with server.tcp() as tcp:
            send_frame(tcp, field(20, b""))
            nat = decode(decode(receive_frame(tcp))[21])
            self.assertEqual(decode(nat[2])[1], 5)

    def test_websocket_reconnect_keeps_new_presence_and_route(self):
        server = self.server("hbbs")
        old = WebSocket(server)
        self.addCleanup(old.close)
        peer = self.register(server, websocket=old)
        new = WebSocket(server)
        self.addCleanup(new.close)
        self.register(server, peer=peer, websocket=new)
        old.close()
        time.sleep(.1)
        with server.tcp(-1) as client:
            send_frame(client, field(23, field(2, peer) + field(2, "missing-peer")))
            response = decode(receive_frame(client))
            self.assertEqual(decode(response[24])[1], b"\x80")
        sender = self.udp()
        sender.sendto(field(8, field(1, peer) + field(3, LICENSE)), (server.host, server.port))
        punch = decode(decode(new.recv())[9])
        self.assertEqual(punch[5], 1)
        self.assertEqual(punch[3], 2)

    def test_hbbs_console_preserves_relay_capacities_and_auth_toggles(self):
        relay = self.server("hbbr")
        address = f"{relay.host}:{relay.port}"
        server = self.server("hbbs", args=("--relay-servers", address + ":25"))
        self.assertIn("always-use-relay", server.console("h"))
        self.assertEqual(server.console("aur"), "ALWAYS_USE_RELAY: false\n")
        server.console("aur Y")
        self.assertEqual(server.console("aur"), "ALWAYS_USE_RELAY: true\n")
        server.console("aur invalid")
        self.assertEqual(server.console("aur"), "ALWAYS_USE_RELAY: true\n")
        server.console("aur N")
        self.assertIn(address, server.console("rs"))
        self.assertEqual(server.console("ml"), "MUST_LOGIN: false\n")
        server.console("ml Y")
        self.assertEqual(server.console("ml"), "MUST_LOGIN: false\n")
        for command in ("ib", "ib 0", "ib 192.0.2.10 -", "ic", "ic 0", "ic missing-peer -", "pr", "pr 0 0", "pr -", "rg", "tg 8.8.8.8 1.1.1.1"):
            server.console(command)

    def test_hbbr_console_limits_lists_and_number_formats(self):
        server = self.server("hbbr")
        self.assertIn("total-bandwidth", server.console("h"))
        for command, expected in (("ls 1.5", "1.5Mb/s\n"), ("sb 0", "0Mb/s\n"), ("tb 4", "4Mb/s\n"),
                                  ("dt 0.5", "0.5\n"), ("t 0", "0s\n")):
            server.console(command)
            self.assertEqual(server.console(command.split()[0]), expected)
        for add, query, remove in (("ba", "b", "br"), ("Ba", "B", "Br")):
            server.console(f"{add} 192.0.2.1|192.0.2.2")
            self.assertEqual(server.console(f"{query} 192.0.2.1"), "true\n")
            server.console(f"{remove} 192.0.2.1")
            self.assertEqual(server.console(f"{query} 192.0.2.1"), "false\n")
            server.console(f"{remove} all")
            self.assertEqual(server.console(query), "")

    def relay_pair(self, server, first_ws, second_ws):
        clients = [WebSocket(server) if ws else server.tcp() for ws in (first_ws, second_ws)]
        for client in clients:
            self.addCleanup(client.close)
        request = field(18, field(2, str(uuid.uuid4())) + field(6, LICENSE))
        for client in clients:
            client.send(request) if isinstance(client, WebSocket) else send_frame(client, request)
            time.sleep(.1)
        return clients

    def test_relay_transports_and_large_payloads_in_both_directions(self):
        server = self.server("hbbr")
        payload = bytes(range(256)) * 1200
        for transports in ((False, False), (True, True), (True, False), (False, True)):
            with self.subTest(transports=transports):
                first, second = self.relay_pair(server, *transports)
                for source, target in ((first, second), (second, first)):
                    if isinstance(source, WebSocket):
                        source.send(payload)
                    elif any(transports):
                        send_frame(source, payload)
                    else:
                        source.sendall(payload)
                    received = target.recv() if isinstance(target, WebSocket) else receive_frame(target) if any(transports) else receive(target, len(payload))
                    self.assertEqual(received, payload)
                first.close()
                second.close()
        wait_for(lambda: not server.console("u").strip())

    def test_relay_bad_license_and_blocklisted_ip_are_rejected(self):
        server = self.server("hbbr")
        for ws in (False, True):
            with self.subTest(ws=ws):
                client = WebSocket(server) if ws else server.tcp()
                self.addCleanup(client.close)
                request = field(18, field(2, "invalid-license-pair") + field(6, "wrong"))
                client.send(request) if ws else send_frame(client, request)
                self.assertEqual((client.socket if ws else client).recv(1), b"")
        server.console(f"Ba {HOST}")
        with server.tcp() as client:
            send_frame(client, field(18, field(2, "blocked-pair") + field(6, LICENSE)))
            try:
                self.assertEqual(client.recv(1), b"")
            except ConnectionResetError:
                pass

    def test_message_bounds_reject_headers_without_receiving_payload(self):
        for kind, bound in (("hbbs", 64 << 10), ("hbbr", 128 << 10)):
            server = self.server(kind)
            with self.subTest(kind=kind, transport="tcp"), server.tcp() as client:
                client.sendall(frame_header(bound + 1))
                self.assertEqual(client.recv(1), b"")
            ws = WebSocket(server)
            self.addCleanup(ws.close)
            with self.subTest(kind=kind, transport="websocket"):
                ws.socket.sendall(b"\x82\xff" + struct.pack("!Q", bound + 1) + b"mask")
                self.assertEqual(ws.socket.recv(1), b"")
            self.assertIsNone(server.process.poll())

    def test_agent_registers_actual_port_with_auth_and_custom_ca(self):
        api = self.api(tls=True)
        env = api.environment()
        env["RD_API_CA_CERT"] = str(api.cert)
        server = self.server("hbbr", environment=env)
        wait_for(lambda: api.calls("/api/node/heartbeat"))
        registration = api.calls("/api/node/register")[0]
        self.assertEqual(registration[2]["addr"], f"8.8.8.8:{server.port}")
        self.assertEqual(registration[2]["lan_addr"], f"10.20.30.40:{server.port}")
        self.assertEqual(registration[1]["x-node-secret"], env["RD_NODE_SECRET"])
        self.assertEqual(registration[1]["x-rustdesk-key"], env["RD_NODE_KEY"])

    def test_agent_rejects_untrusted_tls_and_accepts_explicit_legacy_mode(self):
        api = self.api(tls=True)
        strict = self.server("hbbr", environment=api.environment())
        time.sleep(1)
        self.assertFalse(api.calls("/api/node/register"))
        self.assertIsNone(strict.process.poll())
        env = api.environment()
        env["RD_API_INSECURE_TLS"] = "true"
        self.server("hbbr", environment=env)
        wait_for(lambda: api.calls("/api/node/register"))

    def test_agent_does_not_send_heartbeat_after_business_registration_failure(self):
        api = self.api()
        api.post_code = 401
        self.server("hbbr", environment=api.environment())
        wait_for(lambda: api.calls("/api/node/register"))
        time.sleep(.2)
        self.assertFalse(api.calls("/api/node/heartbeat"))

    def test_agent_hot_limits_rotation_and_restart_cache(self):
        api = self.api()
        api.config = {"limit_speed_mbps": 3, "total_bandwidth_mbps": 7, "single_bandwidth_mbps": 0,
                      "downgrade_threshold": .25, "downgrade_start_check_sec": 0}
        env = api.environment()
        server = self.server("hbbr", environment=env)
        wait_for(lambda: (server.directory / ".node_secret").exists(), seconds=25)
        self.assertEqual(server.console("ls"), "3Mb/s\n")
        self.assertEqual(server.console("tb"), "7Mb/s\n")
        self.assertEqual(server.console("sb"), "0Mb/s\n")
        self.assertEqual(server.console("dt"), "0.25\n")
        self.assertEqual(server.console("t"), "0s\n")
        cache = server.directory / ".node_secret"
        self.assertEqual(cache.read_text().strip(), api.secret)
        self.assertEqual(cache.stat().st_mode & 0o777, 0o600)
        server.stop()
        self.assertNotIn(api.secret, server.output())
        before = len(api.calls("/api/node/register"))
        restarted = Server("hbbr", server.directory, environment=env)
        self.addCleanup(restarted.stop)
        restarted.ready()
        wait_for(lambda: len(api.calls("/api/node/register")) > before)
        self.assertEqual(api.calls("/api/node/register")[-1][1]["x-node-secret"], api.secret)

    def test_agent_platform_relays_override_scheduler_without_restart(self):
        api = self.api()
        relay = self.server("hbbr")
        platform = f"{relay.host}:{relay.port}"
        api.config = {"relay_servers": [platform]}
        api.relays = [{"addr": "192.0.2.100:21117", "lan_addr": "10.1.1.1:21117"}]
        server = self.server("hbbs", environment=api.environment())
        wait_for(lambda: api.calls("/api/node/relays"), seconds=25)
        wait_for(lambda: platform in server.console("rs"))
        self.assertNotIn("192.0.2.100", server.console("rs"))
        self.assertNotIn("10.1.1.1", server.console("rs"))
        self.assertIsNone(server.process.poll())

    def test_dotenv_and_custom_config_load_before_agent_start(self):
        api = self.api()
        dotenv = "\n".join(f"{key}={value}" for key, value in api.environment().items())
        for kind in ("hbbs", "hbbr"):
            with self.subTest(kind=kind):
                before = len(api.calls("/api/node/register"))
                custom = {".env": dotenv}
                args = ()
                if kind == "hbbs":
                    custom["custom.ini"] = "RD_NODE_KEY=custom-config-node-key\n"
                    args = ("-c", "custom.ini")
                self.server(kind, files=custom, args=args)
                wait_for(lambda: len(api.calls("/api/node/register")) > before)
                latest = api.calls("/api/node/register")[-1]
                self.assertEqual(latest[2]["kind"], kind)
                self.assertEqual(latest[1]["x-rustdesk-key"], "custom-config-node-key" if kind == "hbbs" else "container-node-key")

    def test_utilities_generate_validate_and_report_bad_input_without_panics(self):
        binary = str(BIN / "rustdesk-utils")
        generated = subprocess.run([binary, "genkeypair"], capture_output=True, timeout=5)
        self.assertEqual(generated.returncode, 0)
        public, secret = [line.split(":", 1)[1].strip() for line in generated.stdout.decode().splitlines()]
        valid = subprocess.run([binary, "validatekeypair", public, secret], capture_output=True, timeout=5)
        self.assertEqual(valid.returncode, 0)
        self.assertIn(b"Key pair is VALID", valid.stdout)
        for args in ((), ("unknown",), ("validatekeypair",), ("validatekeypair", "invalid!", "invalid!"), ("doctor",), ("doctor", "nonexistent.invalid")):
            with self.subTest(command=args):
                result = subprocess.run([binary, *args], capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"panicked", result.stderr)
        for address in ("127.0.0.1", "localhost", "::1"):
            result = subprocess.run([binary, "doctor", address], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"21119", result.stdout)


if __name__ == "__main__":
    for binary in ("hbbs", "hbbr"):
        if not (BIN / binary).is_file():
            raise SystemExit(f"Build the server binaries before running these tests: {BIN / binary}")
    unittest.main(verbosity=2)
