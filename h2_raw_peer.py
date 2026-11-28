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
  /credits         200, "sent=..;inc0=..;s1_sent=..;s1_inc=.." : DATA bytes sent
                   (flow-controlled, padding included) and WINDOW_UPDATE increments
                   received, for the connection and for stream 1

If the peer waits more than 10 s for a window update it drops the connection.
"""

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
