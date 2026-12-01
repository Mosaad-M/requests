"""A hand-rolled HTTP/2 peer for test_h2_local.mojo (port 18447, started by test_h2_server.py).

The `h2` package behind test_h2_server.py enforces the protocol on both sides, so it
cannot misbehave on purpose and does not show how the client's frames reached the
wire. This peer writes and reads frames itself (hyperframe + hpack), keeps its own
flow-control books, and answers by path:

  /info            200, "first=<bytes in the first TLS record after the handshake>:<types>"
                   (a client that sends its preface, SETTINGS and window raise in one
                   write gives one record of 70 bytes; the types are 4 and 8)
  /large?kb=N      200, N KB in 16384-byte frames that obey both windows
  /padded?n=N      200, N DATA frames of 1 content byte and 255 bytes of padding
                   (257 flow-controlled bytes each); obeys both windows, so a client
                   that does not credit padding stalls it
  /overrun?mb=N    200, N MiB of DATA that ignores both windows
  /pieces?kb=N&piece=P  200, N KB of a position-dependent pattern, each DATA frame
                   written to the socket in pieces of P bytes (frames cut at every offset)
  /stray           DATA for a stream the client never opened, then a 200 "after-stray"
  /badpad          DATA whose Pad Length is longer than the frame (a protocol error)
  /padonly         a DATA frame that is all padding, then DATA "ok"
  /fuzz?seed=S&n=N[&bad=1]  N bytes of the position pattern in DATA frames of random size and
                   padding, with PING and DATA for an unknown stream mixed in, the bytes cut at
                   random points across frames; bad=1 ends with a Pad Length past its frame
  /biglen          200 with content-length 999999999 and 5 bytes of body
  /credits         200, "sent=..;inc0=..;s1_sent=..;s1_inc=.." : DATA bytes sent
                   (flow-controlled, padding included) and WINDOW_UPDATE increments
                   received, for the connection and for stream 1

If the peer waits more than 10 s for a window update it drops the connection.
"""

import random
import socket
import ssl
import threading
import urllib.parse

import hpack
from hyperframe.frame import DataFrame, Frame, HeadersFrame, SettingsFrame

PORT_RAW = 18447
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
FRAME = 16384


class Peer:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.dec = hpack.Decoder()
        self.enc = hpack.Encoder()
        self.conn_win = 65535
        self.init_win = 65535
        self.stream_win = {}
        self.sent = 0           # flow-controlled DATA bytes sent, whole connection
        self.inc0 = 0           # WINDOW_UPDATE increments received on stream 0
        self.s_sent = {}
        self.s_inc = {}
        self.queue = []         # (stream_id, path) received, not yet answered
        self.first_len = None
        self.first_types = []
        self.in_first = False

    # -- reading -------------------------------------------------------------
    def pump(self, timeout):
        self.sock.settimeout(timeout)
        data = self.sock.recv(65535)
        if not data:
            raise EOFError
        first = self.first_len is None
        if first:
            self.first_len = len(data)
            self.in_first = True
            assert data.startswith(PREFACE)
            data = data[len(PREFACE):]
        self.buf += data
        while len(self.buf) >= 9:
            frame, length = Frame.parse_frame_header(memoryview(self.buf[:9]))
            if len(self.buf) < 9 + length:
                break
            frame.parse_body(memoryview(self.buf[9:9 + length]))
            self.buf = self.buf[9 + length:]
            self.on_frame(frame)
        self.in_first = False

    def on_frame(self, f):
        if self.in_first:
            self.first_types.append(f.type)
        name = type(f).__name__
        if name == "SettingsFrame":
            if "ACK" not in f.flags:
                if 4 in f.settings:
                    self.init_win = f.settings[4]
                self.sock.sendall(SettingsFrame(0, flags=["ACK"]).serialize())
        elif name == "WindowUpdateFrame":
            if f.stream_id == 0:
                self.conn_win += f.window_increment
                self.inc0 += f.window_increment
            else:
                self.stream_win[f.stream_id] = self.stream_win.get(f.stream_id, self.init_win) + f.window_increment
                self.s_inc[f.stream_id] = self.s_inc.get(f.stream_id, 0) + f.window_increment
        elif name == "HeadersFrame":
            headers = dict(self.dec.decode(f.data))
            self.stream_win.setdefault(f.stream_id, self.init_win)
            self.queue.append((f.stream_id, headers[":path"]))

    # -- writing -------------------------------------------------------------
    def headers(self, sid, end_stream=False):
        block = self.enc.encode([(":status", "200")])
        flags = ["END_HEADERS"] + (["END_STREAM"] if end_stream else [])
        self.sock.sendall(HeadersFrame(sid, data=block, flags=flags).serialize())

    def raw(self, ftype, flags, sid, payload):
        n = len(payload)
        self.sock.sendall(bytes([n >> 16, (n >> 8) & 255, n & 255, ftype, flags]) + sid.to_bytes(4, "big") + payload)

    def wait_window(self, sid, length):
        while length > self.conn_win or length > self.stream_win[sid]:
            self.pump(10)

    def account(self, sid, length):
        self.conn_win -= length
        self.stream_win[sid] -= length
        self.sent += length
        self.s_sent[sid] = self.s_sent.get(sid, 0) + length

    def data(self, sid, content, pad, end, obey):
        length = len(content) + (1 + pad if pad is not None else 0)
        while obey and (length > self.conn_win or length > self.stream_win[sid]):
            self.pump(10)
        f = DataFrame(sid, data=content, flags=["END_STREAM"] if end else [])
        if pad is not None:
            f.flags.add("PADDED")
            f.pad_length = pad
        self.sock.sendall(f.serialize())
        self.conn_win -= length
        self.stream_win[sid] -= length
        self.sent += length
        self.s_sent[sid] = self.s_sent.get(sid, 0) + length

    def wire(self, ftype, flags, sid, payload):
        n = len(payload)
        return bytes([n >> 16, (n >> 8) & 255, n & 255, ftype, flags]) + sid.to_bytes(4, "big") + payload

    def cut_send(self, rng, data):
        i = 0
        while i < len(data):
            n = rng.randint(1, 10) if i < 40 else rng.choice([100, 1000, 16393, 70000])
            self.sock.sendall(data[i:i + n])
            i += n

    def fuzz(self, sid, seed, total, bad):
        rng = random.Random(seed)
        if total == 0 and not bad:
            self.headers(sid, end_stream=True)
            return
        self.headers(sid)
        off = 0
        ended = False
        while True:
            group, conn_len, stream_len = b"", 0, 0
            for _ in range(rng.randint(1, 4)):
                r = rng.random()
                if r < 0.1:
                    group += self.wire(6, 0, 0, bytes(8))
                elif r < 0.2:
                    stray = bytes(rng.randint(0, 300))
                    group += self.wire(0, 0, 99, stray)
                    conn_len += len(stray)
                elif off < total:
                    pad = rng.choice([None, None, 0, 1, 255, rng.randint(0, 255)])
                    room = FRAME - (1 + pad if pad is not None else 0)
                    n = min(rng.choice([0, 1, 2, 100, 1000, 16383, 16384, rng.randint(0, 16384)]), room, total - off)
                    content = bytes((off + i) % 251 for i in range(n))
                    off += n
                    last = off == total and not bad and rng.random() < 0.8
                    ended = ended or last
                    payload = bytes([pad]) + content + bytes(pad) if pad is not None else content
                    group += self.wire(0, (1 if last else 0) | (8 if pad is not None else 0), sid, payload)
                    conn_len += len(payload)
                    stream_len += len(payload)
            while conn_len > self.conn_win or stream_len > self.stream_win[sid]:
                self.pump(10)
            self.cut_send(rng, group)
            self.account(sid, stream_len)
            self.conn_win -= conn_len - stream_len
            self.sent += conn_len - stream_len
            if off == total:
                break
        if bad:
            self.raw(0, 0x8 | 0x1, sid, bytes([200]) + b"hello")
        elif not ended:
            self.raw(0, 1, sid, b"")

    def respond(self, sid, path):
        url = urllib.parse.urlparse(path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if url.path == "/info":
            body = ("first=%d:%s" % (self.first_len, ",".join(str(t) for t in self.first_types))).encode()
            self.headers(sid)
            self.data(sid, body, None, True, True)
        elif url.path == "/credits":
            body = ("sent=%d;inc0=%d;s1_sent=%d;s1_inc=%d" % (
                self.sent, self.inc0, self.s_sent.get(1, 0), self.s_inc.get(1, 0))).encode()
            self.headers(sid)
            self.data(sid, body, None, True, True)
        elif url.path == "/large":
            total = int(q.get("kb", "1")) * 1024
            self.headers(sid)
            off = 0
            while off < total:
                n = min(FRAME, total - off)
                self.data(sid, b"x" * n, None, off + n == total, True)
                off += n
        elif url.path == "/padded":
            n = int(q.get("n", "1"))
            self.headers(sid)
            for i in range(n):
                self.data(sid, bytes([97 + i % 26]), 255, i == n - 1, True)
        elif url.path == "/pieces":
            total = int(q.get("kb", "1")) * 1024
            piece = int(q.get("piece", "1"))
            self.headers(sid)
            off = 0
            while off < total:
                n = min(FRAME, total - off)
                content = bytes((off + i) % 251 for i in range(n))
                self.wait_window(sid, n)
                wire = DataFrame(sid, data=content, flags=["END_STREAM"] if off + n == total else []).serialize()
                for k in range(0, len(wire), piece):
                    self.sock.sendall(wire[k:k + piece])
                self.account(sid, n)
                off += n
        elif url.path == "/stray":
            self.raw(0, 0, 99, b"stray")
            self.headers(sid)
            self.data(sid, b"after-stray", None, True, True)
        elif url.path == "/badpad":
            self.headers(sid)
            self.raw(0, 0x8 | 0x1, sid, bytes([200]) + b"hello")
        elif url.path == "/padonly":
            self.headers(sid)
            self.raw(0, 0x8, sid, bytes([4]) + b"\0\0\0\0")
            self.data(sid, b"ok", None, True, True)
        elif url.path == "/fuzz":
            self.fuzz(sid, int(q["seed"]), int(q["n"]), q.get("bad") == "1")
        elif url.path == "/biglen":
            block = self.enc.encode([(":status", "200"), ("content-length", "999999999")])
            self.sock.sendall(HeadersFrame(sid, data=block, flags=["END_HEADERS"]).serialize())
            self.data(sid, b"short", None, True, True)
        elif url.path == "/overrun":
            total = int(q.get("mb", "1")) << 20
            self.headers(sid)
            off = 0
            while off < total:
                n = min(FRAME, total - off)
                self.data(sid, b"x" * n, None, off + n == total, False)
                off += n
        else:
            self.headers(sid, end_stream=True)

    def serve(self):
        self.sock.sendall(SettingsFrame(0).serialize())
        while True:
            self.pump(10)
            while self.queue:
                sid, path = self.queue.pop(0)
                self.respond(sid, path)


def run(ctx_factory):
    ctx = ctx_factory()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT_RAW))
    srv.listen(8)

    def one(raw):
        try:
            with ctx.wrap_socket(raw, server_side=True) as tls:
                Peer(tls).serve()
        except (ssl.SSLError, OSError, EOFError, AssertionError, KeyError):
            pass  # the client went away

    while True:
        raw, _ = srv.accept()
        threading.Thread(target=one, args=(raw,), daemon=True).start()
