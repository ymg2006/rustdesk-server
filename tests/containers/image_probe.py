"""Probe the actual production images over an isolated container network."""
import json
import os
import socket
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, "/tests")
from production_e2e import WebSocket, decode, field, receive, receive_frame, send_frame, wait_for

hbbs = SimpleNamespace(host=os.environ["RUSTDESK_HBBS_HOST"], port=21116)
hbbr = SimpleNamespace(host=os.environ["RUSTDESK_HBBR_HOST"], port=21117)


def ready(service):
    def connect():
        try:
            with socket.create_connection((service.host, service.port), timeout=.5):
                return True
        except OSError:
            return False
    wait_for(connect, seconds=15)


for service in (hbbs, hbbr):
    ready(service)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(5)
    udp.sendto(field(15, field(1, "image-peer-123") + field(2, "image-peer-uuid") + field(3, bytes([7]) * 32)), (hbbs.host, hbbs.port))
    registered = decode(udp.recvfrom(65536)[0])
    assert decode(registered[16]).get(1, 0) == 0
with socket.create_connection((hbbs.host, 21115), timeout=5) as nat:
    send_frame(nat, field(20, b""))
    assert decode(decode(receive_frame(nat))[21])[1] == nat.getsockname()[1]

payload = bytes(range(256)) * 1200
for transports in ((False, False), (True, True), (False, True), (True, False)):
    first_ws, second_ws = transports
    first = WebSocket(hbbr) if first_ws else socket.create_connection((hbbr.host, hbbr.port), timeout=5)
    second = WebSocket(hbbr) if second_ws else socket.create_connection((hbbr.host, hbbr.port), timeout=5)
    try:
        request = field(18, field(2, "image-pair-" + str(transports)) + field(6, "container-test-license"))
        for endpoint in (first, second):
            endpoint.send(request) if isinstance(endpoint, WebSocket) else send_frame(endpoint, request)
            time.sleep(.15)
        for source, target in ((first, second), (second, first)):
            if isinstance(source, WebSocket):
                source.send(payload)
            elif any(transports):
                send_frame(source, payload)
            else:
                source.sendall(payload)
            result = target.recv() if isinstance(target, WebSocket) else receive_frame(target) if any(transports) else receive(target, len(payload))
            assert result == payload, transports
    finally:
        first.close()
        second.close()

print(json.dumps({"udp_registration": True, "tcp_nat": True, "tcp_relay": True,
                  "websocket_relay": True, "mixed_transports": True, "bidirectional_large_payloads": True}))
