#!/usr/bin/env python3
"""WebSocket round trip through ZAP for ci/smoke-test.sh (standard library only).

    ws-check.py PROXY_PORT URL [CA_FILE]

URL is ws://host:port/path or wss://host:port/path. Sends one text frame and
expects the target to echo it. Exits 0 on success and prints what happened.

It waits briefly after the 101 before sending: ZAP 2.17.1 itself (with or
without the egress guard) sometimes drops a frame sent the instant the
handshake completes. Measured: 19 of 30 immediate sends echoed through the
published image without the guard; 20 of 20 with this pause.
"""
import base64
import os
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit


def recv_until(sock, marker):
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def main():
    port, url = int(sys.argv[1]), urlsplit(sys.argv[2])
    cafile = sys.argv[3] if len(sys.argv) > 3 else None
    host, tport = url.hostname, url.port
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    path = url.path or "/"
    if url.scheme == "wss":
        sock.sendall(f"CONNECT {host}:{tport} HTTP/1.1\r\nHost: {host}:{tport}\r\n\r\n".encode())
        head = recv_until(sock, b"\r\n\r\n")
        if b" 200" not in head.split(b"\r\n", 1)[0]:
            print("CONNECT refused:", head[:80])
            return 1
        ctx = ssl.create_default_context(cafile=cafile)
        sock = ctx.wrap_socket(sock, server_hostname=host)
        target = path
    else:
        target = f"http://{host}:{tport}{path}"
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET {target} HTTP/1.1\r\nHost: {host}:{tport}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    head = recv_until(sock, b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode(errors="replace")
    if " 101" not in status:
        print("no upgrade:", status)
        return 1
    rest = head.split(b"\r\n\r\n", 1)[1]
    time.sleep(0.3)
    msg = b"zap-hardened websocket check"
    mask = os.urandom(4)
    sock.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
    data = rest
    while len(data) < 2 + len(msg):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    if data[:2] == bytes([0x81, len(msg)]) and data[2:2 + len(msg)] == msg:
        print(f"{status}; echo received")
        return 0
    print("unexpected frame:", data[:40])
    return 1


if __name__ == "__main__":
    sys.exit(main())
