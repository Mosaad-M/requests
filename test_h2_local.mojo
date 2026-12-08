# ============================================================================
# test_h2_local.mojo — HTTP/2 against a local server (multiplexing, flow
# control, limits, GOAWAY, deadline). No public network needed.
# ============================================================================
#
# Requires test_h2_server.py (ports 18443-18445; needs the `h2` package).
# Run: pixi run test-h2-local
#
# ============================================================================

from std.time import perf_counter_ns
from tcp import TcpSocket
from tls.socket import TlsSocket
from crypto.cert import X509Cert, cert_parse
from crypto.pem import pem_decode
from hpack import HpackHeader, HpackDynTable, hpack_encode_block, hpack_decode_block
from h2_conn import (
    Http2Conn,
    H2Request,
    H2Response,
    h2_preface_and_settings_exchange,
    h2_request,
    h2_request_many,
)
from http_client import HttpClient, HttpHeaders, Request, Session, BearerAuth

comptime NORMAL = "https://localhost:18443"
comptime LIMITED = "https://localhost:18444"
comptime GOAWAY = "https://localhost:18445"
comptime TLS12 = "https://localhost:18446"
comptime RAW_PORT = 18447   # h2_raw_peer.py: hand-written frames, own flow-control books
comptime RECV_WINDOW = 4194304
comptime CREDIT_SLACK = 2 * 1048576 + 16384   # unacknowledged DATA stays under half a window plus a frame


def assert_eq(actual: Int, expected: Int, label: String) raises:
    if actual != expected:
        raise Error(label + ": expected " + String(expected) + ", got " + String(actual))


def assert_str(actual: String, expected: String, label: String) raises:
    if actual != expected:
        raise Error(label + ": expected '" + expected + "', got '" + actual + "'")


def assert_true(condition: Bool, label: String) raises:
    if not condition:
        raise Error(label + ": expected True")


def now_ms() -> Int:
    return Int(perf_counter_ns()) // 1_000_000


def test_ca() raises -> List[X509Cert]:
    var pem = String("")
    with open("certs/ca.pem", "r") as f:
        pem = f.read()
    var certs = List[X509Cert]()
    var ders = pem_decode(pem, "CERTIFICATE")
    for i in range(len(ders)):
        certs.append(cert_parse(ders[i]))
    return certs^


def local_client() raises -> HttpClient:
    var c = HttpClient(allow_private_ips=True)
    c._ca_bundle = test_ca()
    c._ca_loaded = True
    return c^


def raw_conn(port: Int) raises -> Http2Conn:
    """An h2 connection made by hand, for testing h2_request / h2_request_many."""
    var tcp = TcpSocket()
    tcp.connect("localhost", port, reject_private_ips=False)
    var tls = TlsSocket(tcp.detach())
    var alpn = List[String]()
    alpn.append("h2")
    tls.connect("localhost", test_ca(), alpn_protocols=alpn)
    var conn = Http2Conn()
    conn._tls = tls^
    h2_preface_and_settings_exchange(conn)
    return conn^


def req(path: String, port: Int = 18443) -> H2Request:
    var h = List[HpackHeader]()
    h.append(HpackHeader(":authority", "localhost:" + String(port)))
    return H2Request("GET", path, h^, List[UInt8]())


def pattern(n: Int) -> String:
    """n bytes of a,b,..,z,a,.. (matches the server's check)."""
    var b = List[UInt8](capacity=n)
    for i in range(n):
        b.append(UInt8(97 + i % 26))
    return String(unsafe_from_utf8=b^)


# ── HttpClient over HTTP/2 ───────────────────────────────────────────────────


def test_single_get_over_h2() raises:
    var c = local_client()
    var r = c.get(NORMAL + "/n/1")
    assert_eq(r.status_code, 200, "status")
    assert_str(r.body, "resp-1", "body")
    assert_str(r.status_text, "", "HTTP/2 has no reason phrase")


def test_tls12_server_that_selects_h2_still_gets_h2() raises:
    # Guards the tls >= 1.11.0 floor: with the probe gone, the ALPN result that
    # tls reports on TLS 1.2 is the only way such a server gets h2 (tls 1.10.0
    # returned "" and this fails there).
    var c = local_client()
    var r = c.get(TLS12 + "/n/1")
    assert_eq(r.status_code, 200, "status")
    assert_str(r.body, "resp-1", "body")
    assert_str(r.status_text, "", "served over h2, not HTTP/1.1")
    var r2 = c.get(TLS12 + "/n/2")
    assert_str(r2.body, "resp-2", "second body")
    assert_eq(c.connections_opened, 1, "one connection for two requests")


def test_two_set_cookie_headers_and_caller_content_length_over_h2() raises:
    var c = local_client()
    assert_eq(c.get(NORMAL + "/n/1").status_code, 200, "warm-up")
    _ = c.get(NORMAL + "/two-cookies")
    assert_eq(c.cookie_count(), 2, "both Set-Cookie headers stored")
    assert_str(c.get(NORMAL + "/cookie-echo").body, "first=1; second=2", "both cookies sent back")
    var h = HttpHeaders()
    h.add("Content-Length", "4")
    assert_str(c.post(NORMAL + "/cl-count", "abcd", h).body, "1", "one content-length with a body")


def test_binary_body_round_trip_over_h2() raises:
    var c = local_client()
    # The first request on a connection goes out before the server's smaller
    # stream window arrives (as in test_upload_respects_flow_control, which starts
    # with 1 byte), so warm the connection up first.
    assert_eq(c.get(NORMAL + "/n/1").status_code, 200, "warm-up")
    var data = List[UInt8]()
    for i in range(70000):  # past one 16384-byte frame and the 65535 default window
        data.append(UInt8(i % 256))
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    var r = c.post(NORMAL + "/echo-bytes", data, h)
    assert_eq(r.status_code, 200, "status")
    assert_eq(c.connections_opened, 1, "one connection")
    var got = r.content()
    assert_eq(len(got), len(data), "echoed length")
    for i in range(len(data)):
        if got[i] != data[i]:
            raise Error("byte " + String(i) + " differs")
    var r2 = c.request("PUT", NORMAL + "/echo-bytes", Span(data), h)
    assert_eq(len(r2.content()), len(data), "request() Span echoed length")


def test_get_many_in_order() raises:
    var c = local_client()
    var urls = List[String]()
    for i in range(8):
        urls.append(NORMAL + "/n/" + String(i))
    var rs = c.get_many(urls)
    assert_eq(len(rs), 8, "count")
    for i in range(8):
        assert_str(rs[i].body, "resp-" + String(i), "body " + String(i))
        assert_str(rs[i].status_text, "", "stream " + String(i) + " served over h2")


def test_get_many_is_concurrent() raises:
    # 5 requests, each held 400 ms by the server. Sequential: 2000 ms.
    # First goes alone (400), the other four overlap (400): about 800 ms.
    var c = local_client()
    var urls = List[String]()
    for i in range(5):
        urls.append(NORMAL + "/n/" + String(i) + "?ms=400")
    var t0 = now_ms()
    var rs = c.get_many(urls)
    var took = now_ms() - t0
    assert_eq(len(rs), 5, "count")
    for i in range(5):
        assert_str(rs[i].body, "resp-" + String(i), "body " + String(i))
    assert_true(took < 1500, "requests overlapped, took " + String(took) + " ms")


def test_get_many_beyond_concurrent_stream_limit() raises:
    # Server allows 2 concurrent streams; 12 URLs must still all arrive in order.
    var c = local_client()
    var urls = List[String]()
    for i in range(12):
        urls.append(LIMITED + "/n/" + String(i) + "?ms=50")
    var rs = c.get_many(urls)
    assert_eq(len(rs), 12, "count")
    for i in range(12):
        assert_str(rs[i].body, "resp-" + String(i), "body " + String(i))


def test_get_many_mixed_statuses() raises:
    var c = local_client()
    var urls = List[String]()
    urls.append(NORMAL + "/n/0")
    urls.append(NORMAL + "/status/404")
    urls.append(NORMAL + "/status/204")
    urls.append(NORMAL + "/n/3")
    var rs = c.get_many(urls)
    assert_eq(rs[0].status_code, 200, "0")
    assert_eq(rs[1].status_code, 404, "1")
    assert_eq(rs[2].status_code, 204, "2")
    assert_eq(rs[3].status_code, 200, "3")


def test_get_many_two_hosts() raises:
    var c = local_client()
    var urls = List[String]()
    urls.append(NORMAL + "/n/a")
    urls.append(LIMITED + "/n/b")
    urls.append(NORMAL + "/n/c")
    urls.append(LIMITED + "/n/d")
    var rs = c.get_many(urls)
    assert_str(rs[0].body, "resp-a", "a")
    assert_str(rs[1].body, "resp-b", "b")
    assert_str(rs[2].body, "resp-c", "c")
    assert_str(rs[3].body, "resp-d", "d")


def _tag(t: String) -> HttpHeaders:
    var h = HttpHeaders()
    h.add("X-Tag", t)
    return h^


def test_request_many_range_reads_on_one_connection() raises:
    # 16 range GETs, each with its own Range header: every body is its own slice
    # of the server's 0,1,..,250,0,.. pattern, all over one h2 connection.
    var c = local_client()
    var reqs = List[Request]()
    for i in range(16):
        var h = HttpHeaders()
        var lo = i * 3000 + 7
        h.add("Range", "bytes=" + String(lo) + "-" + String(lo + 999))
        reqs.append(Request("GET", NORMAL + "/range", h))
    var rs = c.request_many(reqs)
    assert_eq(len(rs), 16, "count")
    for i in range(16):
        var lo = i * 3000 + 7
        assert_eq(rs[i].status_code, 206, "status " + String(i))
        var b = rs[i].to_bytes()
        assert_eq(len(b), 1000, "length " + String(i))
        for j in range(1000):
            if Int(b[j]) != (lo + j) % 251:
                raise Error("range " + String(i) + " byte " + String(j) + " is not its own slice")
    assert_eq(c.connections_opened, 1, "one connection for 16 requests")


def test_request_many_each_request_is_its_own() raises:
    var c = local_client()
    var body = List[UInt8]()
    for i in range(5):
        body.append(UInt8(i))
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("a")))
    reqs.append(Request("PUT", NORMAL + "/whoami", _tag("b"), body))
    reqs.append(Request("DELETE", NORMAL + "/whoami", _tag("c")))
    reqs.append(Request("GET", NORMAL + "/whoami"))
    reqs.append(Request("PUT", NORMAL + "/whoami", _tag("e"), String("xyz")))
    var rs = c.request_many(reqs)
    assert_eq(c.connections_opened, 1, "all of it on one connection")
    assert_str(rs[0].body, "GET:0:a:", "0")
    assert_str(rs[1].body, "PUT:5:b:", "1")
    assert_str(rs[2].body, "DELETE:0:c:", "2")
    assert_str(rs[3].body, "GET:0::", "3")
    assert_str(rs[4].body, "PUT:3:e:", "4")


def test_request_many_unsafe_methods_go_alone_in_order() raises:
    # POST/PATCH/PUT/DELETE are never multiplexed (a re-sent one could repeat a
    # side effect), but they keep their place in the result list.
    var c = local_client()
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("a")))
    reqs.append(Request("POST", NORMAL + "/whoami", _tag("b"), String("12")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("c")))
    reqs.append(Request("PATCH", NORMAL + "/whoami", _tag("d"), String("1234")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("e")))
    var rs = c.request_many(reqs)
    assert_str(rs[0].body, "GET:0:a:", "0")
    assert_str(rs[1].body, "POST:2:b:", "1")
    assert_str(rs[2].body, "GET:0:c:", "2")
    assert_str(rs[3].body, "PATCH:4:d:", "3")
    assert_str(rs[4].body, "GET:0:e:", "4")
    # Six held 300 ms each take about 1800 ms one after another; with PUT/DELETE multiplexed it would be about 1200.
    var posts = List[Request]()
    posts.append(Request("POST", NORMAL + "/whoami?ms=300", _tag("0"), String("x")))
    posts.append(Request("PUT", NORMAL + "/whoami?ms=300", _tag("1"), String("x")))
    posts.append(Request("PUT", NORMAL + "/whoami?ms=300", _tag("2"), String("x")))
    posts.append(Request("DELETE", NORMAL + "/whoami?ms=300", _tag("3")))
    posts.append(Request("DELETE", NORMAL + "/whoami?ms=300", _tag("4")))
    posts.append(Request("PATCH", NORMAL + "/whoami?ms=300", _tag("5"), String("x")))
    var t0 = now_ms()
    _ = c.request_many(posts)
    var took = now_ms() - t0
    assert_true(took >= 1600, "unsafe methods were sent one by one, took " + String(took) + " ms")


def test_request_many_redirect_in_batch_is_followed() raises:
    # A redirect answer goes back through the normal path; the others in the batch are unaffected.
    var c = local_client()
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("a")))
    reqs.append(Request("GET", NORMAL + "/r307", _tag("b")))
    reqs.append(Request("GET", NORMAL + "/r303", _tag("c")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("d")))
    var rs = c.request_many(reqs)
    assert_str(rs[0].body, "GET:0:a:", "0")
    assert_str(rs[1].body, "GET:0:b:", "307 followed")
    assert_eq(len(rs[1].history), 1, "307 took one hop")
    assert_str(rs[2].body, "GET:0:c:", "303 followed")
    assert_str(rs[3].body, "GET:0:d:", "3")


def test_request_many_head_and_duplicates() raises:
    var c = local_client()
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/n/1"))
    reqs.append(Request("HEAD", NORMAL + "/n/1"))
    reqs.append(Request("GET", NORMAL + "/n/1"))
    reqs.append(Request("OPTIONS", NORMAL + "/n/1"))
    var rs = c.request_many(reqs)
    assert_str(rs[0].body, "resp-1", "GET")
    assert_eq(rs[1].status_code, 200, "HEAD status")
    assert_str(rs[2].body, "resp-1", "duplicate URL")
    assert_eq(rs[3].status_code, 200, "OPTIONS status")
    assert_eq(c.connections_opened, 1, "one connection")


def test_request_many_bad_header_sends_nothing() raises:
    # A header with CR/LF on a later request must be refused before anything goes out.
    var c = local_client()
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("a")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("b")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("v\r\nX-Evil: 1")))
    var raised = False
    try:
        _ = c.request_many(reqs)
    except e:
        raised = String(e).startswith("ValidationError")
    assert_true(raised, "CRLF in a header value rejected")
    assert_eq(c.connections_opened, 0, "nothing was sent")
    var h = HttpHeaders()
    h.add("X A", "v")
    h.add("Bad:Key", "v")
    var reqs2 = List[Request]()
    reqs2.append(Request("GET", NORMAL + "/whoami"))
    reqs2.append(Request("GET", NORMAL + "/whoami", h))
    raised = False
    try:
        _ = c.request_many(reqs2)
    except e:
        raised = String(e).startswith("ValidationError")
    assert_true(raised, "colon in a header key rejected")
    assert_eq(c.connections_opened, 0, "still nothing sent")


def test_request_many_is_concurrent() raises:
    # Each held 400 ms by the server. The first goes alone, the other four overlap.
    var c = local_client()
    var reqs = List[Request]()
    for i in range(5):
        reqs.append(Request("GET", NORMAL + "/whoami?ms=400", _tag(String(i))))
    var t0 = now_ms()
    var rs = c.request_many(reqs)
    var took = now_ms() - t0
    for i in range(5):
        assert_str(rs[i].body, "GET:0:" + String(i) + ":", "body " + String(i))
    assert_true(took < 1500, "requests overlapped, took " + String(took) + " ms")


def test_request_many_invalid_method_sends_nothing() raises:
    var c = local_client()
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami"))
    reqs.append(Request("get", NORMAL + "/whoami"))
    var raised = False
    try:
        _ = c.request_many(reqs)
    except e:
        raised = String(e).startswith("ValidationError")
    assert_true(raised, "lowercase method rejected")
    assert_eq(c.connections_opened, 0, "nothing was sent")


def test_session_request_many_merges_session_headers() raises:
    var s = Session(allow_private_ips=True)
    s.client._ca_bundle = test_ca()
    s.client._ca_loaded = True
    s.set_auth(BearerAuth("tok"))
    var reqs = List[Request]()
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("a")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("b")))
    reqs.append(Request("GET", NORMAL + "/whoami", _tag("c")))
    var rs = s.request_many(reqs)
    for i in range(3):
        assert_str(rs[i].body, "GET:0:" + String(chr(97 + i)) + ":Bearer tok", "session auth on request " + String(i))


def test_large_download_with_flow_control() raises:
    var c = local_client()
    var r = c.get(NORMAL + "/large?kb=600")
    assert_eq(r.status_code, 200, "status")
    assert_eq(r.body.byte_length(), 600 * 1024, "all 600 KB arrived")


def test_download_past_the_receive_window() raises:
    # Our advertised stream and connection windows are 4 MiB: 10 MiB only
    # arrives if the client credits the peer back (in half-window steps).
    var c = local_client()
    var r = c.get(NORMAL + "/large?kb=10240")
    assert_eq(r.status_code, 200, "status")
    assert_eq(r.body.byte_length(), 10240 * 1024, "all 10 MiB arrived")


def test_many_streams_past_the_connection_window() raises:
    # Each stream stays under the half-window credit threshold (no stream
    # WINDOW_UPDATE is sent), but together they pass the 4 MiB connection
    # window, so only the connection-level credit keeps the data flowing.
    # A stalled stream would be retried on a new connection after 30 s, so the
    # deadline and the connection count are what catch a missing credit.
    var c = local_client()
    c.total_timeout_secs = 15
    var urls = List[String]()
    for _ in range(8):
        urls.append(NORMAL + "/large?kb=1024")
    var rs = c.get_many(urls)
    for i in range(8):
        assert_eq(rs[i].body.byte_length(), 1024 * 1024, "body " + String(i) + " complete")
    assert_eq(c.connections_opened, 1, "one connection carried all 8")


def raw_get(mut conn: Http2Conn, path: String, max_body: Int = 104857600) raises -> H2Response:
    var reqs = List[H2Request]()
    reqs.append(req(path, RAW_PORT))
    var rs = h2_request_many(conn, reqs, max_body)
    return rs[0].copy()


def field(text: String, key: String) raises -> Int:
    """The integer after `key=` in "a=1;b=2"."""
    for part in text.split(";"):
        var kv = part.split("=")
        if String(kv[0]) == key:
            return Int(String(kv[1]))
    raise Error("no field " + key + " in " + text)


def check_credit(text: String, label: String, stream: Bool = True) raises:
    """The client credited the peer back what it received: never more, and
    less only by the unacknowledged tail (under half a window plus a frame)."""
    var sent = field(text, "sent")
    var credited = field(text, "inc0") - (RECV_WINDOW - 65535)   # minus the raise sent with the preface
    assert_true(credited <= sent, label + ": connection credit " + String(credited) + " exceeds the " + String(sent) + " bytes received")
    assert_true(sent - credited <= CREDIT_SLACK, label + ": connection credit " + String(credited) + " lags the " + String(sent) + " bytes received")
    if not stream:
        return   # the client reset that stream, so it owes it no credit
    var s1_sent = field(text, "s1_sent")
    var s1_inc = field(text, "s1_inc")
    assert_true(s1_inc <= s1_sent, label + ": stream credit " + String(s1_inc) + " exceeds the " + String(s1_sent) + " bytes received")
    assert_true(s1_sent - s1_inc <= CREDIT_SLACK, label + ": stream credit " + String(s1_inc) + " lags the " + String(s1_sent) + " bytes received")


def test_preface_settings_and_window_raise_in_one_write() raises:
    # SSL_read returns one record, so the peer sees how the bytes were written:
    # preface (24) + SETTINGS (9 + 24) + WINDOW_UPDATE (13) = 70 bytes in one record.
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/info")
    assert_str(String(unsafe_from_utf8=r.body.copy()), "first=70:4,8", "first record")


def test_credit_is_exact_for_a_large_download() raises:
    # Over-crediting (a counter that is not reset) or under-crediting shows in
    # the peer's books, which the 10 MiB download does not otherwise reveal.
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/large?kb=10240")
    assert_eq(len(r.body), 10240 * 1024, "all 10 MiB arrived")
    var c = raw_get(conn, "/credits")
    check_credit(String(unsafe_from_utf8=c.body.copy()), "10 MiB")


def test_padding_is_not_data_but_is_credited() raises:
    # 20000 frames with 1 content byte and 255 bytes of padding are 4.9 MiB of
    # flow control: past the 4 MiB window, so a client that credits only the
    # content stalls the peer (which then drops the connection after 10 s).
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/padded?n=20000")
    assert_eq(len(r.body), 20000, "only the content bytes, no padding")
    for i in range(20000):
        if r.body[i] != UInt8(97 + i % 26):
            raise Error("content byte " + String(i) + " wrong")
    var c = raw_get(conn, "/credits")
    var text = String(unsafe_from_utf8=c.body.copy())
    assert_eq(field(text, "sent"), 20000 * 257, "peer sent 20000 padded frames")
    check_credit(text, "padded")


def _check_pattern_body(body: List[UInt8], n: Int, label: String) raises:
    assert_eq(len(body), n, label + ": length")
    for i in range(n):
        if body[i] != UInt8(i % 251):
            raise Error(label + ": byte " + String(i) + " wrong")


def test_frames_cut_into_pieces_arrive_intact() raises:
    # DATA frames are read in place from the TLS buffer: a frame split into
    # many records, or a record holding the end of one frame and the start of
    # the next, must not shift a byte.
    var conn = raw_conn(RAW_PORT)
    var pieces = List[Int]()
    var sizes = List[Int]()
    pieces.append(1)
    sizes.append(48)
    pieces.append(7)
    sizes.append(256)
    pieces.append(100)
    sizes.append(1024)
    pieces.append(4093)
    sizes.append(2048)
    pieces.append(16393)
    sizes.append(20480)
    for k in range(len(pieces)):
        var r = raw_get(conn, "/pieces?kb=" + String(sizes[k]) + "&piece=" + String(pieces[k]))
        _check_pattern_body(r.body, sizes[k] * 1024, "piece=" + String(pieces[k]))


def test_data_for_an_unknown_stream_is_skipped_in_place() raises:
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/stray")
    assert_str(String(unsafe_from_utf8=r.body.copy()), "after-stray", "body after stray DATA")
    var r2 = raw_get(conn, "/stray")   # the connection is still aligned on frame boundaries
    assert_str(String(unsafe_from_utf8=r2.body.copy()), "after-stray", "second body")


def test_pad_length_past_the_frame_is_an_error() raises:
    var conn = raw_conn(RAW_PORT)
    var message = String("")
    try:
        _ = raw_get(conn, "/badpad")
    except e:
        message = String(e)
    assert_true("padding" in message, "padding error expected, got '" + message + "'")


def test_frame_of_only_padding_adds_no_content() raises:
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/padonly")
    assert_str(String(unsafe_from_utf8=r.body.copy()), "ok", "padding-only frame")


def test_oversized_content_length_is_not_trusted() raises:
    var conn = raw_conn(RAW_PORT)
    var reqs = List[H2Request]()
    reqs.append(req("/biglen", RAW_PORT))
    var rs = h2_request_many(conn, reqs)
    assert_eq(rs[0].status, 200, "status")
    assert_str(String(unsafe_from_utf8=rs[0].body.copy()), "short", "body")
    # the peer claimed 999999999 bytes; the reserve is capped at the 4 MiB window
    assert_true(rs[0].body.capacity() <= RECV_WINDOW, "reserved " + String(rs[0].body.capacity()) + " bytes for a 5 byte body")
    var conn2 = raw_conn(RAW_PORT)
    var reqs2 = List[H2Request]()
    reqs2.append(req("/biglen", RAW_PORT))
    var rs2 = h2_request_many(conn2, reqs2, 1000)   # max_body bounds the reserve too
    assert_true(rs2[0].body.capacity() <= 4096, "reserved " + String(rs2[0].body.capacity()) + " bytes under max_body 1000")


def test_random_frame_layouts_arrive_intact() raises:
    # /fuzz cuts random DATA frames (empty, padded, 16384 bytes, with PING and
    # DATA for an unknown stream between them) at random points. One connection
    # carries them all, so a single misread would shift every later response.
    var conn = raw_conn(RAW_PORT)
    for seed in range(300):
        var n = (seed * 7919 + 13) % 120001
        if seed % 25 == 0:
            n = 16384 * (seed // 25)
        var r = raw_get(conn, "/fuzz?seed=" + String(seed) + "&n=" + String(n))
        _check_pattern_body(r.body, n, "seed " + String(seed))


def test_random_frame_layouts_ending_in_bad_padding_fail() raises:
    for seed in range(40):
        var conn = raw_conn(RAW_PORT)
        var n = (seed * 3571) % 60001
        var message = String("")
        try:
            _ = raw_get(conn, "/fuzz?seed=" + String(seed) + "&n=" + String(n) + "&bad=1")
        except e:
            message = String(e)
        assert_true("padding" in message, "seed " + String(seed) + ": padding error expected, got '" + message + "'")


def test_peer_that_ignores_the_window_is_capped() raises:
    # The peer sends 6 MiB at once into a 4 MiB window. Nothing in the client
    # enforces the window, so the response cap is what bounds memory: the stream
    # fails at 1 MiB, and the rest is read and credited by the next call.
    var conn = raw_conn(RAW_PORT)
    var r = raw_get(conn, "/overrun?mb=6", 1048576)
    assert_true(r.error.byte_length() > 0, "the overrunning stream fails")
    assert_true("exceeds size limit" in r.error, "fails on the size limit: " + r.error)
    assert_true(len(r.body) <= 1048576, "no more than the cap is kept")
    _ = raw_get(conn, "/info")   # the peer reads our credits only between answers
    var c = raw_get(conn, "/credits")
    var text = String(unsafe_from_utf8=c.body.copy())
    assert_true(field(text, "sent") >= 6 * 1048576, "peer sent all 6 MiB")
    check_credit(text, "overrun", stream=False)


def test_upload_respects_flow_control() raises:
    # The server's stream window is 16384 and the connection window 65535:
    # 200 KB cannot go out without waiting for WINDOW_UPDATEs.
    var c = local_client()
    var sizes = List[Int]()
    sizes.append(1)
    sizes.append(16384)
    sizes.append(16385)
    sizes.append(65535)
    sizes.append(65536)
    sizes.append(200000)
    for k in range(len(sizes)):
        var n = sizes[k]
        var r = c.post(NORMAL + "/echo", pattern(n))
        assert_eq(r.status_code, 200, "status for " + String(n))
        var j = r.json()
        assert_eq(j.get_int("len"), n, "server received all " + String(n) + " bytes")
        assert_true(j.get_bool("ok"), "payload intact for " + String(n))


def test_interim_response_skipped() raises:
    var c = local_client()
    var r = c.get(NORMAL + "/interim")
    assert_eq(r.status_code, 200, "final status, not 103")
    assert_str(r.body, "after-interim", "body")


def test_trailers_do_not_break_response() raises:
    var c = local_client()
    var r = c.get(NORMAL + "/trailers")
    assert_eq(r.status_code, 200, "status")
    assert_str(r.body, "with-trailers", "body")


def test_mid_connection_settings_acknowledged() raises:
    var c = local_client()
    assert_str(c.get(NORMAL + "/midsettings").body, "settings-sent", "first")
    assert_str(c.get(NORMAL + "/acked").body, "yes", "server saw our SETTINGS ACK")


def test_stream_reset_fails_only_that_request() raises:
    var c = local_client()
    var raised = False
    try:
        _ = c.get(NORMAL + "/rst")
    except e:
        raised = True
        assert_true("RST_STREAM" in String(e), "error names RST_STREAM: " + String(e))
    assert_true(raised, "reset stream must raise")
    assert_str(c.get(NORMAL + "/n/ok").body, "resp-ok", "client still works")


# ── Limits ───────────────────────────────────────────────────────────────────


def test_h2_body_limit() raises:
    var c = local_client()
    c.max_response_bytes = 100 * 1024
    var raised = False
    try:
        _ = c.get(NORMAL + "/large?kb=300")
    except e:
        raised = True
        assert_true("size limit" in String(e), "error mentions the limit: " + String(e))
    assert_true(raised, "300 KB over a 100 KB limit must raise")
    assert_eq(c.get(NORMAL + "/large?kb=50").status_code, 200, "under the limit still works")


def test_h2_header_limit_and_continuation() raises:
    var c = local_client()
    c.max_header_bytes = 100 * 1024
    var r = c.get(NORMAL + "/hdrbig?kb=40")
    assert_eq(r.status_code, 200, "40 KB header block (CONTINUATION) accepted")
    assert_eq(r.headers.get("x-big").byte_length(), 40 * 1024, "header value intact")
    var c2 = local_client()
    c2.max_header_bytes = 16 * 1024
    var raised = False
    try:
        _ = c2.get(NORMAL + "/hdrbig?kb=40")
    except e:
        raised = True
        assert_true("size limit" in String(e), "error mentions the limit: " + String(e))
    assert_true(raised, "40 KB header block over a 16 KB limit must raise")


def test_hpack_decode_limit() raises:
    # 3000 copies of one 1 KB header: the compressed block is ~1 KB + 3000 index
    # bytes, the decoded list is ~3 MB.
    var enc = HpackDynTable(65536)
    var headers = List[HpackHeader]()
    var big = String("")
    for _ in range(1024):
        big += "a"
    for _ in range(3000):
        headers.append(HpackHeader("x-bomb", big))
    var block = hpack_encode_block(headers, enc, False)
    assert_true(len(block) < 6000, "block is small: " + String(len(block)))
    var dec = HpackDynTable(65536)
    var raised = False
    try:
        _ = hpack_decode_block(block, dec, 64 * 1024)
    except e:
        raised = True
        assert_true("size limit" in String(e), String(e))
    assert_true(raised, "decoded list over the limit must raise")
    var dec2 = HpackDynTable(65536)
    assert_eq(len(hpack_decode_block(block, dec2)), 3000, "no limit: decodes everything")


# ── h2_request_many directly ─────────────────────────────────────────────────


def test_request_many_isolates_failures() raises:
    var conn = raw_conn(18443)
    var reqs = List[H2Request]()
    reqs.append(req("/n/0"))
    reqs.append(req("/rst"))
    reqs.append(req("/n/2"))
    var rs = h2_request_many(conn, reqs)
    assert_str(rs[0].error, "", "stream 0 ok")
    assert_eq(rs[0].status, 200, "stream 0 status")
    assert_true("RST_STREAM" in rs[1].error, "stream 1 reset: " + rs[1].error)
    assert_str(rs[2].error, "", "stream 2 ok")
    assert_eq(len(rs[2].body), 6, "stream 2 body")
    # the connection survives
    var again = h2_request_many(conn, [req("/n/3")])
    assert_eq(again[0].status, 200, "connection reusable")


def test_request_many_keeps_h2_request_signature() raises:
    var conn = raw_conn(18443)
    var h = List[HpackHeader]()
    h.append(HpackHeader(":authority", "localhost:18443"))
    var r = h2_request(conn, "GET", "/n/9", h, List[UInt8]())
    assert_eq(r[0], 200, "status")
    assert_eq(len(r[2]), 6, "body")


def test_raw_upload_obeys_peer_windows() raises:
    # No client-level retry here: a window overrun makes the server drop the
    # connection and h2_request raise. The first request lets the server's
    # 16384-byte stream window (sent after its first SETTINGS) take effect.
    var conn = raw_conn(18443)
    var h = List[HpackHeader]()
    h.append(HpackHeader(":authority", "localhost:18443"))
    _ = h2_request(conn, "GET", "/n/0", h, List[UInt8]())
    var body = List[UInt8](capacity=200000)
    for i in range(200000):
        body.append(UInt8(97 + i % 26))
    var r = h2_request(conn, "POST", "/echo", h, body)
    assert_eq(r[0], 200, "status")
    var text = String(unsafe_from_utf8=r[2].copy())
    assert_true("\"len\": 200000" in text and "true" in text, "server got every byte intact: " + text)


def test_request_many_goaway_marks_unopened_streams() raises:
    var conn = raw_conn(18445)
    var reqs = List[H2Request]()
    for i in range(6):
        reqs.append(req("/n/" + String(i) + "?ms=100", 18445))
    var rs = h2_request_many(conn, reqs)
    var ok = 0
    var goaway = 0
    for i in range(6):
        if rs[i].error == "":
            ok += 1
        elif rs[i].error.startswith("GOAWAY"):
            goaway += 1
    assert_eq(ok, 3, "first three streams answered")
    assert_eq(goaway, 3, "the rest report GOAWAY (safe to resend)")
    assert_true(conn._goaway, "connection flagged so it is not reused")


def test_request_many_deadline() raises:
    var conn = raw_conn(18443)
    var reqs = List[H2Request]()
    reqs.append(req("/n/0?ms=3000"))
    var raised = False
    var t0 = now_ms()
    try:
        _ = h2_request_many(conn, reqs, deadline_ns=Int(perf_counter_ns()) + 1_000_000_000)
    except e:
        raised = True
        assert_true(String(e).startswith("TimeoutError"), String(e))
    assert_true(raised, "must time out")
    assert_true(now_ms() - t0 < 2500, "near the deadline")


# ── GOAWAY, deadline and retries through HttpClient ──────────────────────────


def test_get_many_survives_goaway() raises:
    var c = local_client()
    var urls = List[String]()
    for i in range(6):
        urls.append(GOAWAY + "/n/" + String(i) + "?ms=100")
    var rs = c.get_many(urls)
    assert_eq(len(rs), 6, "count")
    for i in range(6):
        assert_str(rs[i].body, "resp-" + String(i), "body " + String(i))


def test_h2_deadline() raises:
    var c = local_client()
    c.total_timeout_secs = 1
    var t0 = now_ms()
    var raised = False
    try:
        _ = c.get(NORMAL + "/n/1?ms=3000")
    except e:
        raised = True
        assert_true(String(e).startswith("TimeoutError"), String(e))
    assert_true(raised, "must time out")
    assert_true(now_ms() - t0 < 2500, "near the deadline")
    # a later call on the same client is not poisoned
    c.total_timeout_secs = 0
    assert_str(c.get(NORMAL + "/n/ok").body, "resp-ok", "client usable afterwards")


def test_h2_total_timeout_ms() raises:
    var c = local_client()
    # warm the pool: a pooled connection keeps its own timeout, so only the
    # deadline cap can stop the stall below at 300 ms
    assert_str(c.get(NORMAL + "/n/warm").body, "resp-warm", "warm the pool")
    c.total_timeout_ms = 300
    var t0 = now_ms()
    var raised = False
    try:
        _ = c.get(NORMAL + "/n/1?ms=4000")
    except e:
        raised = True
        assert_true(String(e).startswith("TimeoutError"), String(e))
    var took = now_ms() - t0
    assert_true(raised, "must time out")
    assert_true(took >= 250 and took < 2000, "300 ms h2 deadline took " + String(took) + " ms")
    # the pooled h2 connection gets its own timeout back
    c.total_timeout_ms = 0
    assert_str(c.get(NORMAL + "/n/ok?ms=800").body, "resp-ok", "client usable afterwards")


def test_h2_ms_deadline_restores_pooled_timeout() raises:
    var c = local_client()
    assert_str(c.get(NORMAL + "/n/warm").body, "resp-warm", "warm the pool")
    c.total_timeout_ms = 400
    assert_str(c.get(NORMAL + "/n/fast").body, "resp-fast", "call under a 400 ms deadline")
    c.total_timeout_ms = 0
    # 800 ms > the 400 ms cap a missing restore would leave behind
    assert_str(c.get(NORMAL + "/n/slow?ms=800").body, "resp-slow", "no stale cap afterwards")
    assert_eq(c.connections_opened, 1, "all calls shared one connection")


def test_get_many_deadline() raises:
    var c = local_client()
    c.total_timeout_secs = 1
    var urls = List[String]()
    for i in range(4):
        urls.append(NORMAL + "/n/" + String(i) + "?ms=3000")
    var raised = False
    var t0 = now_ms()
    try:
        _ = c.get_many(urls)
    except e:
        raised = True
        assert_true(String(e).startswith("TimeoutError"), String(e))
    assert_true(raised, "must time out")
    assert_true(now_ms() - t0 < 2500, "near the deadline")


def test_h2_retry_on_503() raises:
    var c = local_client()
    c.max_retries = 2
    c.retry_backoff_ms = 100
    var t0 = now_ms()
    var r = c.get(NORMAL + "/status/503")
    var took = now_ms() - t0
    assert_eq(r.status_code, 503, "last 503 returned")
    assert_true(took >= 140, "waited between attempts, took " + String(took) + " ms")


def test_header_and_trailer_limit_is_cumulative() raises:
    var c = local_client()
    c.max_header_bytes = 16 * 1024
    var raised = False
    try:
        _ = c.get(NORMAL + "/hdrtrailer?kb=10")   # 10 KB header + 10 KB trailer
    except e:
        raised = True
        assert_true("size limit" in String(e), String(e))
    assert_true(raised, "two 10 KB blocks over a 16 KB limit must raise")
    var c2 = local_client()
    c2.max_header_bytes = 64 * 1024
    assert_eq(c2.get(NORMAL + "/hdrtrailer?kb=10").status_code, 200, "fits a 64 KB limit")


def test_batch_total_limit() raises:
    var conn = raw_conn(18443)
    var reqs = List[H2Request]()
    for i in range(4):
        reqs.append(req("/large?kb=100"))
    var rs = h2_request_many(conn, reqs, max_total=250 * 1024)
    var ok = 0
    var capped = 0
    for i in range(4):
        if rs[i].error == "":
            ok += 1
        elif rs[i].error == "batch size limit":
            capped += 1
    assert_true(capped >= 1, "some stream hit the batch cap")
    assert_true(ok >= 1, "others finished")


def test_get_many_batch_limit_falls_back() raises:
    var c = local_client()
    c.max_batch_bytes = 250 * 1024
    var urls = List[String]()
    for _ in range(5):
        urls.append(NORMAL + "/large?kb=100")
    var rs = c.get_many(urls)
    for i in range(5):
        assert_eq(rs[i].body.byte_length(), 100 * 1024, "body " + String(i) + " complete")


def test_get_many_retries_503() raises:
    var c = local_client()
    c.max_retries = 1
    c.retry_backoff_ms = 100
    var urls = List[String]()
    urls.append(NORMAL + "/n/0")
    urls.append(NORMAL + "/status/503")
    var t0 = now_ms()
    var rs = c.get_many(urls)
    assert_eq(rs[1].status_code, 503, "last 503 returned after the retry")
    assert_true(now_ms() - t0 >= 45, "waited before retrying")


def main() raises:
    var passed = 0
    var failed = 0

    def run_test[test_fn: def () thin raises -> None](name: String, mut passed: Int, mut failed: Int):
        try:
            test_fn()
            print("  PASS:", name)
            passed += 1
        except e:
            print("  FAIL:", name, "-", String(e))
            failed += 1

    print("=== HTTP/2 local-server tests ===")
    print("(Requires test_h2_server.py on localhost:18443-18445)")
    print()

    run_test[test_single_get_over_h2]("single GET over h2", passed, failed)
    run_test[test_tls12_server_that_selects_h2_still_gets_h2]("TLS 1.2 server selecting h2 gets h2", passed, failed)
    run_test[test_binary_body_round_trip_over_h2]("binary body round trip over h2", passed, failed)
    run_test[test_two_set_cookie_headers_and_caller_content_length_over_h2]("h2: two Set-Cookie, one Content-Length", passed, failed)
    run_test[test_get_many_in_order]("get_many: in order", passed, failed)
    run_test[test_get_many_is_concurrent]("get_many: requests overlap", passed, failed)
    run_test[test_get_many_beyond_concurrent_stream_limit]("get_many: beyond MAX_CONCURRENT_STREAMS", passed, failed)
    run_test[test_get_many_mixed_statuses]("get_many: mixed statuses", passed, failed)
    run_test[test_get_many_two_hosts]("get_many: two hosts interleaved", passed, failed)
    run_test[test_request_many_range_reads_on_one_connection]("request_many: 16 range reads, one connection", passed, failed)
    run_test[test_request_many_each_request_is_its_own]("request_many: own method, headers and body", passed, failed)
    run_test[test_request_many_unsafe_methods_go_alone_in_order]("request_many: unsafe methods not multiplexed, order kept", passed, failed)
    run_test[test_request_many_redirect_in_batch_is_followed]("request_many: redirect in a batch is followed", passed, failed)
    run_test[test_request_many_head_and_duplicates]("request_many: HEAD, OPTIONS and duplicate URLs", passed, failed)
    run_test[test_request_many_bad_header_sends_nothing]("request_many: bad header on a later request sends nothing", passed, failed)
    run_test[test_request_many_is_concurrent]("request_many: requests overlap", passed, failed)
    run_test[test_request_many_invalid_method_sends_nothing]("request_many: invalid method sends nothing", passed, failed)
    run_test[test_session_request_many_merges_session_headers]("Session.request_many merges session headers", passed, failed)
    run_test[test_large_download_with_flow_control]("600 KB download", passed, failed)
    run_test[test_download_past_the_receive_window]("10 MiB download passes the 4 MiB window", passed, failed)
    run_test[test_many_streams_past_the_connection_window]("8 x 1 MiB streams pass the connection window", passed, failed)
    run_test[test_preface_settings_and_window_raise_in_one_write]("preface, SETTINGS and window raise go out in one write", passed, failed)
    run_test[test_credit_is_exact_for_a_large_download]("credit matches the bytes received (10 MiB)", passed, failed)
    run_test[test_padding_is_not_data_but_is_credited]("padded DATA: content decoded, padding credited", passed, failed)
    run_test[test_frames_cut_into_pieces_arrive_intact]("DATA frames cut into pieces arrive intact", passed, failed)
    run_test[test_data_for_an_unknown_stream_is_skipped_in_place]("DATA for an unknown stream is skipped in place", passed, failed)
    run_test[test_pad_length_past_the_frame_is_an_error]("Pad Length past the frame is an error", passed, failed)
    run_test[test_frame_of_only_padding_adds_no_content]("padding-only DATA frame adds no content", passed, failed)
    run_test[test_oversized_content_length_is_not_trusted]("oversized content-length is not trusted", passed, failed)
    run_test[test_random_frame_layouts_arrive_intact]("random frame layouts arrive intact", passed, failed)
    run_test[test_random_frame_layouts_ending_in_bad_padding_fail]("random layouts ending in bad padding fail", passed, failed)
    run_test[test_peer_that_ignores_the_window_is_capped]("peer that ignores the window hits the response cap", passed, failed)
    run_test[test_upload_respects_flow_control]("uploads 1 B .. 200 KB respect flow control", passed, failed)
    run_test[test_interim_response_skipped]("1xx interim response skipped", passed, failed)
    run_test[test_trailers_do_not_break_response]("trailers do not break the response", passed, failed)
    run_test[test_mid_connection_settings_acknowledged]("mid-connection SETTINGS acknowledged", passed, failed)
    run_test[test_stream_reset_fails_only_that_request]("RST_STREAM fails only that request", passed, failed)

    run_test[test_h2_body_limit]("h2 body limit", passed, failed)
    run_test[test_h2_header_limit_and_continuation]("h2 header limit + CONTINUATION", passed, failed)
    run_test[test_hpack_decode_limit]("HPACK decode limit (indexed-field amplification)", passed, failed)

    run_test[test_request_many_isolates_failures]("h2_request_many: failure isolation", passed, failed)
    run_test[test_request_many_keeps_h2_request_signature]("h2_request keeps its signature", passed, failed)
    run_test[test_raw_upload_obeys_peer_windows]("h2_request: upload obeys peer windows", passed, failed)
    run_test[test_request_many_goaway_marks_unopened_streams]("h2_request_many: GOAWAY", passed, failed)
    run_test[test_request_many_deadline]("h2_request_many: deadline", passed, failed)

    run_test[test_get_many_survives_goaway]("get_many survives GOAWAY", passed, failed)
    run_test[test_h2_deadline]("h2 total deadline", passed, failed)
    run_test[test_h2_total_timeout_ms]("h2 total_timeout_ms (300 ms)", passed, failed)
    run_test[test_h2_ms_deadline_restores_pooled_timeout]("h2 ms deadline: pooled timeout restored", passed, failed)
    run_test[test_get_many_deadline]("get_many total deadline", passed, failed)
    run_test[test_h2_retry_on_503]("h2 retry on 503", passed, failed)
    run_test[test_header_and_trailer_limit_is_cumulative]("h2 header+trailer limit is cumulative", passed, failed)
    run_test[test_batch_total_limit]("h2_request_many: batch total limit", passed, failed)
    run_test[test_get_many_batch_limit_falls_back]("get_many: batch limit falls back to single GETs", passed, failed)
    run_test[test_get_many_retries_503]("get_many retries 503", passed, failed)

    print()
    print("Results:", passed, "passed,", failed, "failed")
    if failed > 0:
        raise Error(String(failed) + " test(s) failed")
