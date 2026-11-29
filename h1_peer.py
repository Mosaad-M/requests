"""HTTP/1.1 peer for test_h1_multi.mojo (request_many over several connections).

Four listeners on 127.0.0.1: 18448 (TLS, ALPN http/1.1 only) and 18449 (plain),
one thread per connection, keep-alive; 18450 (TLS) and 18451 (plain) do the same but
close a connection at once when 3 are already open. Paths:

  /range              206 with BODY[a..b] for "Range: bytes=a-b" (BODY byte i is body_byte(i))
                      ?ms=N waits N ms first, ?dribble=1 sends the answer in 1-7 byte pieces,
                      ?split=1 sends the header block, waits 30 ms, then the body
  /tag                200, body "tag:<X-Tag>" (?ms=N delays)
  /chunked            200, chunked body "chunked-body"
  /close              200 without framing: the body ends when the server closes
  /redirect           302 to /final
  /final              200, body "final"
  /status/<n>         that status, empty body (Content-Length: 0)
  /204, /304          no body
  /head               200 with Content-Length: 5 and, for GET, the body "hello"
  /interim            "100 Continue" first, then 200 "after-interim"
  /reset              closes the connection (RST) without answering
  /reset-once         the first request to it is reset, later ones get 200 "ok-after-reset"
  /stall              never answers
  /big?kb=N           200 with N KB (Content-Length)
  /hdrbig?kb=N        200 with an N KB response header
  /hugecl             200 with Content-Length: 99999999999 and no body
  /extra              200 "first", immediately followed by a second whole response
  /connclose          200 "bye" with Connection: close, then closes
  /cookie             200 with Set-Cookie: sid=abc
  /needcookie         200, body "cookie:<Cookie header>"
  /dropidle           200 "dropped", after closing every other open connection on this port
  /stats              200, "accepted=<connections>;max_inflight=<most requests served at once>;requests=<requests served>"
  /204extra           204 followed by 5 stray bytes
  /stats?reset=1      also zeroes both counters

BODY is 4 MiB of a repeating pattern, so any slice can be checked by value.
"""

import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "server.pem")
KEY = os.path.join(HERE, "certs", "server.key")
PORT_TLS, PORT_PLAIN = 18448, 18449
PORT_CAPPED_TLS, PORT_CAPPED = 18450, 18451  # like the two above, but at most CAP connections at once
CAP = 3


def body_byte(i):
    return (i * 7 + 13) % 251


_PATTERN = bytes(body_byte(i) for i in range(251))  # body_byte has period 251
BODY = (_PATTERN * ((4 << 20) // 251 + 1))[:4 << 20]

lock = threading.Lock()
stats = {"accepted": 0, "inflight": 0, "max_inflight": 0, "requests": 0}
reset_once_done = set()
registry = {}  # port -> open connections


def read_head(sock, buf):
    while b"\r\n\r\n" not in buf:
        data = sock.recv(65536)
        if not data:
            return None, b""
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def respond(sock, status, headers, body, method="GET", framing=True):
    reason = {200: "OK", 204: "No Content", 206: "Partial Content", 302: "Found", 304: "Not Modified", 503: "Service Unavailable"}.get(status, "X")
    lines = ["HTTP/1.1 %d %s" % (status, reason)]
    for k, v in headers:
        lines.append("%s: %s" % (k, v))
    if framing:
        lines.append("Content-Length: %d" % len(body))
    head = ("\r\n".join(lines) + "\r\n\r\n").encode()
    return head, (b"" if method == "HEAD" else body)


def send_pieces(sock, data, dribble):
    if not dribble:
        sock.sendall(data)
        return
    i = 0
    n = 1
    while i < len(data):
        sock.sendall(data[i:i + n])
        i += n
        n = n % 7 + 1
        time.sleep(0.001)


def handle_request(sock, port, method, target, headers):
    """Returns False if the connection must close afterwards."""
    url = urllib.parse.urlparse(target)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
    path = url.path
    ms = int(q.get("ms", "0"))
    dribble = q.get("dribble") == "1"
    if ms:
        time.sleep(ms / 1000.0)

    def send(status, hdrs, body, framing=True, split=False):
        head, payload = respond(sock, status, hdrs, body, method, framing)
        if split:
            sock.sendall(head)
            time.sleep(0.03)
            sock.sendall(payload)
        else:
            send_pieces(sock, head + payload, dribble)

    if path == "/range":
        lo, hi = headers["range"][len("bytes="):].split("-")
        lo, hi = int(lo), int(hi)
        send(206, [("Content-Range", "bytes %d-%d/%d" % (lo, hi, len(BODY)))], BODY[lo:hi + 1], split=q.get("split") == "1")
    elif path == "/tag":
        send(200, [], ("tag:" + headers.get("x-tag", "")).encode())
    elif path == "/chunked":
        payload = b"5\r\nchunk\r\n7\r\ned-body\r\n0\r\n\r\n"
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        send_pieces(sock, head + payload, dribble)
    elif path == "/close":
        sock.sendall(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited-body")
        return False
    elif path == "/redirect":
        send(302, [("Location", "/final")], b"")
    elif path == "/final":
        send(200, [], b"final")
    elif path.startswith("/status/"):
        send(int(path[8:]), [], b"")
    elif path in ("/204", "/304"):
        send(int(path[1:]), [], b"", framing=False)
    elif path == "/204extra":
        sock.sendall(b"HTTP/1.1 204 No Content\r\n\r\nstray")
    elif path == "/head":
        send(200, [], b"hello")
    elif path == "/interim":
        sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        time.sleep(0.01)
        send(200, [], b"after-interim")
    elif path == "/reset":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        return False
    elif path == "/reset-once":
        with lock:
            first = "reset-once" not in reset_once_done
            reset_once_done.add("reset-once")
        if first:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return False
        send(200, [], b"ok-after-reset")
    elif path == "/stall":
        time.sleep(30)
        return False
    elif path == "/big":
        send(200, [], b"x" * (int(q.get("kb", "1")) * 1024))
    elif path == "/hdrbig":
        send(200, [("X-Big", "a" * (int(q.get("kb", "1")) * 1024))], b"ok")
    elif path == "/hugecl":
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n")
        time.sleep(1)
    elif path == "/extra":
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirstHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
    elif path == "/connclose":
        send(200, [("Connection", "close")], b"bye")
        return False
    elif path == "/cookie":
        send(200, [("Set-Cookie", "sid=abc; Path=/")], b"cookie-set")
    elif path == "/needcookie":
        send(200, [], ("cookie:" + headers.get("cookie", "")).encode())
    elif path == "/dropidle":
        with lock:
            others = [c for c in registry[port] if c is not sock]
        for c in others:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        send(200, [], b"dropped")
    elif path == "/stats":
        with lock:
            body = ("accepted=%d;max_inflight=%d;requests=%d" % (stats["accepted"], stats["max_inflight"], stats["requests"])).encode()
            if q.get("reset") == "1":
                stats["requests"] = 0
                stats["accepted"] = 0
                stats["max_inflight"] = 0
        send(200, [], body)
    else:
        send(404, [], b"not found")
    return True


def serve(sock, port):
    buf = b""
    try:
        while True:
            head, buf = read_head(sock, buf)
            if head is None:
                return
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
            counted = not (target.startswith("/stats") or target.startswith("/stall"))
            if counted:
                with lock:
                    stats["requests"] += 1
                    stats["inflight"] += 1
                    stats["max_inflight"] = max(stats["max_inflight"], stats["inflight"])
            try:
                keep = handle_request(sock, port, method, target, headers)
            finally:
                if counted:
                    with lock:
                        stats["inflight"] -= 1
            if not keep:
                return
    except (OSError, ssl.SSLError, ValueError):
        pass
    finally:
        with lock:
            registry[port].discard(sock)
        try:
            sock.close()
        except OSError:
            pass


def listen(port, ctx, cap=0):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    registry[port] = set()
    while True:
        raw, _ = srv.accept()
        with lock:
            if cap and len(registry[port]) >= cap:
                raw.close()
                continue
            stats["accepted"] += 1
            registry[port].add(raw)

        def one(raw=raw):
            try:
                s = ctx.wrap_socket(raw, server_side=True) if ctx else raw
            except (ssl.SSLError, OSError):
                with lock:
                    registry[port].discard(raw)
                raw.close()
                return
            with lock:
                registry[port].discard(raw)
                registry[port].add(s)
            serve(s, port)

        threading.Thread(target=one, daemon=True).start()


def main():
    sys.path.insert(0, HERE)
    import test_h2_server
    test_h2_server.ensure_certs()  # the throwaway test CA and localhost certificate
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.set_alpn_protocols(["http/1.1"])
    threading.Thread(target=listen, args=(PORT_TLS, ctx), daemon=True).start()
    threading.Thread(target=listen, args=(PORT_PLAIN, None), daemon=True).start()
    threading.Thread(target=listen, args=(PORT_CAPPED_TLS, ctx, CAP), daemon=True).start()
    threading.Thread(target=listen, args=(PORT_CAPPED, None, CAP), daemon=True).start()
    print("h1 test peer on", PORT_TLS, PORT_PLAIN, PORT_CAPPED_TLS, PORT_CAPPED, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
