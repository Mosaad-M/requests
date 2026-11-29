# ============================================================================
# test_h1_multi.mojo — request_many over several HTTP/1.1 connections
# ============================================================================
#
# Requires h1_peer.py (TLS on 18448, plain on 18449). Run: pixi run test-h1-multi
#
# ============================================================================

from std.time import perf_counter_ns, sleep
from crypto.cert import X509Cert, cert_parse
from crypto.pem import pem_decode
from http_client import HttpClient, HttpHeaders, HttpResponse, Request

comptime TLS = "https://localhost:18448"
comptime PLAIN = "http://127.0.0.1:18449"
comptime CAPPED_TLS = "https://localhost:18450"   # the same peer, at most 3 connections at once
comptime CAPPED_PLAIN = "http://127.0.0.1:18451"
comptime PROXY = "http://127.0.0.1:18081"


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


def client(conns: Int, timeout_ms: Int = 0, timeout_secs: Int = 30) raises -> HttpClient:
    var c = HttpClient(allow_private_ips=True, timeout_secs=timeout_secs, timeout_ms=timeout_ms)
    c._ca_bundle = test_ca()
    c._ca_loaded = True
    c.max_connections_per_host = conns
    return c^


def field(text: String, key: String) raises -> Int:
    for part in text.split(";"):
        var kv = part.split("=")
        if String(kv[0]) == key:
            return Int(String(kv[1]))
    raise Error("no field " + key + " in " + text)


def reset_stats(base: String) raises:
    var c = client(1)
    _ = c.get(base + "/stats?reset=1")


def requests_served(base: String) raises -> Int:
    var c = client(1)
    return field(c.get(base + "/stats").body, "requests")


def max_inflight(base: String) raises -> Int:
    var c = client(1)
    return field(c.get(base + "/stats").body, "max_inflight")


def range_req(base: String, lo: Int, n: Int, query: String = "") -> Request:
    var h = HttpHeaders()
    h.add("Range", "bytes=" + String(lo) + "-" + String(lo + n - 1))
    return Request("GET", base + "/range" + query, h)


def check_range(r: HttpResponse, lo: Int, n: Int, label: String) raises:
    assert_eq(r.status_code, 206, label + " status")
    assert_eq(r.body.byte_length(), n, label + " length")
    var b = r.body.as_bytes()
    for i in range(n):
        if Int(b[i]) != ((lo + i) * 7 + 13) % 251:
            raise Error(label + ": wrong byte at " + String(i))


def plain_req(base: String, path: String, method: String = "GET") -> Request:
    return Request(method, base + path, HttpHeaders())


# ── Core behaviour (run for HTTPS and plain HTTP) ───────────────────────────


def check_ranges_overlap(base: String) raises:
    reset_stats(base)
    var c = client(8)
    var reqs = List[Request]()
    for i in range(16):
        reqs.append(range_req(base, i * 1000, 1000, "?ms=100"))
    var t0 = now_ms()
    var rs = c.request_many(reqs)
    var ms = now_ms() - t0
    for i in range(16):
        check_range(rs[i], i * 1000, 1000, "range " + String(i))
    assert_true(c.connections_opened <= 8, "at most 8 connections, opened " + String(c.connections_opened))
    assert_true(max_inflight(base) >= 4, "the server saw requests overlap: " + String(max_inflight(base)))
    assert_true(ms < 1000, "16 x 100 ms ran in " + String(ms) + " ms (sequential is 1600+)")


def check_large_responses(base: String) raises:
    # 3 MiB bodies are read in several passes per connection (at most 1 MiB
    # each), so records stay buffered between passes: poll() cannot see them.
    # A batch that ignores that waits for the socket timeout instead.
    var c = client(4)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for i in range(4):
        reqs.append(range_req(base, i * 262144, 3 * 1048576))
    var t0 = now_ms()
    var rs = c.request_many(reqs)
    var ms = now_ms() - t0
    for i in range(4):
        check_range(rs[1 + i], i * 262144, 3 * 1048576, "large " + String(i))
    assert_true(ms < 5000, "4 x 3 MiB took " + String(ms) + " ms")


def check_timeout_after_deadline(base: String) raises:
    # A connection opened under a total deadline had its socket timeout capped to
    # the time left; pooled afterwards it must get the normal timeout back.
    var c = client(4)
    c.total_timeout_ms = 1000
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/connclose"))  # its connection is closed: only batch connections are pooled
    for i in range(4):
        reqs.append(range_req(base, i * 10, 10))
    _ = c.request_many(reqs)
    c.total_timeout_ms = 0
    var t0 = now_ms()
    assert_str(c.get(base + "/tag?ms=1600").body, "tag:", "a slow answer on a pooled connection")
    assert_true(now_ms() - t0 < 2400, "one try, not a timeout and a retry: " + String(now_ms() - t0) + " ms")


def check_bodyless_with_stray_bytes(base: String) raises:
    var c = client(3)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for _ in range(4):
        reqs.append(plain_req(base, "/204extra"))
    for i in range(3):
        reqs.append(range_req(base, i * 10, 10))
    var rs = c.request_many(reqs)
    for i in range(4):
        assert_eq(rs[1 + i].status_code, 204, "204 " + String(i))
        assert_eq(rs[1 + i].body.byte_length(), 0, "no body on a 204 " + String(i))
    for i in range(3):
        check_range(rs[5 + i], i * 10, 10, "after the 204s " + String(i))


def check_default_is_sequential(base: String) raises:
    reset_stats(base)
    var c = client(1)
    var reqs = List[Request]()
    for i in range(6):
        reqs.append(range_req(base, i * 100, 100, "?ms=10"))
    var rs = c.request_many(reqs)
    for i in range(6):
        check_range(rs[i], i * 100, 100, "range " + String(i))
    assert_eq(c.connections_opened, 1, "one connection")
    assert_eq(max_inflight(base), 1, "one request at a time")


def check_dribbled(base: String) raises:
    var c = client(4)
    var reqs = List[Request]()
    for i in range(6):
        reqs.append(range_req(base, i * 300, 300, "?dribble=1"))
    for i in range(6):
        reqs.append(range_req(base, 5000 + i * 300, 300, "?split=1"))
    var rs = c.request_many(reqs)
    for i in range(6):
        check_range(rs[i], i * 300, 300, "dribbled " + String(i))
        check_range(rs[6 + i], 5000 + i * 300, 300, "split " + String(i))


def check_pool_reuse(base: String) raises:
    var c = client(6)
    var reqs = List[Request]()
    for i in range(12):
        reqs.append(range_req(base, i * 500, 500, "?ms=20"))
    var rs = c.request_many(reqs)
    var opened = c.connections_opened
    assert_true(opened <= 6, "at most 6 connections")
    rs = c.request_many(reqs)
    assert_eq(c.connections_opened, opened, "the second batch reuses the connections")
    for i in range(12):
        check_range(rs[i], i * 500, 500, "second batch " + String(i))
    _ = c.get(base + "/final")
    assert_eq(c.connections_opened, opened, "request() finds a pooled connection too")


def check_fallbacks(base: String) raises:
    var c = client(4)
    var reqs = List[Request]()
    reqs.append(range_req(base, 0, 100))
    reqs.append(plain_req(base, "/chunked"))
    reqs.append(plain_req(base, "/close"))
    reqs.append(plain_req(base, "/redirect"))
    reqs.append(plain_req(base, "/status/503"))
    reqs.append(plain_req(base, "/204"))
    reqs.append(plain_req(base, "/304"))
    reqs.append(plain_req(base, "/head", "HEAD"))
    reqs.append(plain_req(base, "/interim"))
    reqs.append(range_req(base, 200, 100))
    var rs = c.request_many(reqs)
    check_range(rs[0], 0, 100, "range first")
    assert_str(rs[1].body, "chunked-body", "chunked")
    assert_str(rs[2].body, "close-delimited-body", "close-delimited")
    assert_str(rs[3].body, "final", "redirect followed")
    assert_eq(rs[4].status_code, 503, "503 returned as it is")
    assert_eq(rs[5].status_code, 204, "204")
    assert_eq(rs[6].status_code, 304, "304")
    assert_eq(rs[7].status_code, 200, "HEAD status")
    assert_eq(rs[7].body.byte_length(), 0, "HEAD has no body")
    assert_str(rs[8].body, "after-interim", "1xx skipped")
    check_range(rs[9], 200, 100, "range last")


def check_reset_connection_is_replayed(base: String) raises:
    var c = client(4)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for i in range(3):
        reqs.append(range_req(base, i * 50, 50))
    reqs.append(plain_req(base, "/reset-once"))
    for i in range(3):
        reqs.append(range_req(base, 1000 + i * 50, 50))
    var rs = c.request_many(reqs)
    assert_str(rs[0].body, "final", "first")
    for i in range(3):
        check_range(rs[1 + i], i * 50, 50, "before reset " + String(i))
        check_range(rs[5 + i], 1000 + i * 50, 50, "after reset " + String(i))
    assert_str(rs[4].body, "ok-after-reset", "the reset request was sent again")


def check_connclose(base: String) raises:
    # The server closes right after each answer; the answers must not be thrown
    # away and asked for again, so it sees exactly one request per URL.
    reset_stats(base)
    var c = client(3)
    var reqs = List[Request]()
    for _ in range(7):
        reqs.append(plain_req(base, "/connclose"))
    var rs = c.request_many(reqs)
    for i in range(7):
        assert_str(rs[i].body, "bye", "bye " + String(i))
    assert_eq(requests_served(base), 7, "one request per URL")
    var again = c.request_many(reqs)
    assert_str(again[6].body, "bye", "a second batch after connections were closed")


def check_cookies(base: String) raises:
    var c = client(4)
    _ = c.get(base + "/cookie")
    var reqs = List[Request]()
    for _ in range(6):
        reqs.append(plain_req(base, "/needcookie"))
    var rs = c.request_many(reqs)
    for i in range(6):
        assert_str(rs[i].body, "cookie:sid=abc", "cookie " + String(i))


def check_mixed_methods(base: String) raises:
    var c = client(4)
    var reqs = List[Request]()
    for i in range(5):
        var h = HttpHeaders()
        h.add("X-Tag", String(i))
        reqs.append(Request("GET", base + "/tag", h))
    var hp = HttpHeaders()
    hp.add("X-Tag", "post")
    reqs.append(Request("POST", base + "/tag", hp, String("body")))
    for i in range(3):
        var h = HttpHeaders()
        h.add("X-Tag", String(10 + i))
        reqs.append(Request("GET", base + "/tag", h))
    var rs = c.request_many(reqs)
    for i in range(5):
        assert_str(rs[i].body, "tag:" + String(i), "GET " + String(i))
    assert_str(rs[5].body, "tag:post", "POST")
    for i in range(3):
        assert_str(rs[6 + i].body, "tag:" + String(10 + i), "GET after POST " + String(i))


def check_stalled_connection(base: String) raises:
    var c = client(4, 300)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    reqs.append(plain_req(base, "/stall"))
    for i in range(3):
        reqs.append(range_req(base, i * 10, 10))
    var failed = False
    var t0 = now_ms()
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true("timed out" in String(e) or String(e).startswith("TimeoutError"), "a timeout error: " + String(e))
    assert_true(failed, "the stalled request fails")
    assert_true(now_ms() - t0 < 5000, "gave up after the socket timeout, not 30 s")


def check_response_limit(base: String) raises:
    var c = client(4)
    c.max_response_bytes = 100 * 1024
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    reqs.append(range_req(base, 0, 10))
    reqs.append(plain_req(base, "/big?kb=200"))
    reqs.append(range_req(base, 0, 10))
    var failed = False
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true("size limit" in String(e), "size limit error: " + String(e))
    assert_true(failed, "a response over max_response_bytes raises")


def check_header_limit(base: String) raises:
    var c = client(4)
    c.max_header_bytes = 64 * 1024
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    reqs.append(range_req(base, 0, 10))
    reqs.append(plain_req(base, "/hdrbig?kb=200"))
    reqs.append(range_req(base, 0, 10))
    var failed = False
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true("size limit" in String(e), "header limit error: " + String(e))
    assert_true(failed, "a header block over max_header_bytes raises")


def check_huge_content_length(base: String) raises:
    var c = client(4)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    reqs.append(range_req(base, 0, 10))
    reqs.append(plain_req(base, "/hugecl"))
    reqs.append(range_req(base, 0, 10))
    var t0 = now_ms()
    var failed = False
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true("size limit" in String(e), "size limit error: " + String(e))
    assert_true(failed, "a Content-Length of 99999999999 raises")
    assert_true(now_ms() - t0 < 3000, "refused at the header, without waiting for a body")


def check_extra_bytes(base: String) raises:
    # Bytes after the end of a response must not be read as the next one: the
    # connection is closed, not pooled, and every later answer is its own.
    var c = client(2)
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    reqs.append(plain_req(base, "/extra"))
    reqs.append(plain_req(base, "/extra"))
    for i in range(4):
        reqs.append(range_req(base, i * 10, 10))
    var rs = c.request_many(reqs)
    assert_str(rs[1].body, "first", "first of the doubled answers")
    assert_str(rs[2].body, "first", "first of the doubled answers")
    for i in range(4):
        check_range(rs[3 + i], i * 10, 10, "after the extra bytes " + String(i))
    assert_str(c.get(base + "/final").body, "final", "request() afterwards")


def check_private_addresses_are_refused(base: String) raises:
    var c = HttpClient()  # allow_private_ips defaults to False
    c._ca_bundle = test_ca()
    c._ca_loaded = True
    c.max_connections_per_host = 8
    var reqs = List[Request]()
    for i in range(4):
        reqs.append(range_req(base, i * 10, 10))
    var failed = False
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true("SSRF" in String(e) or "private" in String(e), "an SSRF error: " + String(e))
    assert_true(failed, "request_many does not connect to a loopback address")
    assert_true(c.connections_opened <= 1, "no extra connections were opened")


def check_idle_list(base: String) raises:
    # 8 connections: four fit the pool slots, four wait in the idle list. The
    # next batch must find all eight; once they expire it opens new ones.
    var c = client(8)
    var reqs = List[Request]()
    for i in range(16):
        reqs.append(range_req(base, i * 100, 100, "?ms=100"))
    var rs = c.request_many(reqs)
    var opened = c.connections_opened
    assert_true(opened <= 8, "at most 8 connections, opened " + String(opened))
    rs = c.request_many(reqs)
    assert_eq(c.connections_opened, opened, "the second batch finds the idle connections too")
    for i in range(16):
        check_range(rs[i], i * 100, 100, "second batch " + String(i))
    c.pool_idle_timeout_secs = 1
    sleep(2.2)
    rs = c.request_many(reqs)
    assert_true(c.connections_opened >= opened + 8, "every expired connection is replaced: " + String(c.connections_opened) + " after " + String(opened))
    for i in range(16):
        check_range(rs[i], i * 100, 100, "third batch " + String(i))


def check_through_a_proxy(base: String) raises:
    # Loopback is refused by default, and a proxied target is not checked (the
    # proxy resolves it): the batch can only work through the CONNECT tunnel.
    var c = HttpClient()
    c.trust_env = False
    c._ca_bundle = test_ca()
    c._ca_loaded = True
    c.proxy_url = PROXY
    c.max_connections_per_host = 4
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for i in range(7):
        reqs.append(range_req(base, i * 100, 100, "?ms=50"))
    var rs = c.request_many(reqs)
    assert_str(rs[0].body, "final", "first")
    for i in range(7):
        check_range(rs[1 + i], i * 100, 100, "through the proxy " + String(i))
    assert_true(c.connections_opened >= 2, "several tunnels: " + String(c.connections_opened))


def check_server_limits_connections(base: String) raises:
    # The server takes 3 connections at once and closes the rest on arrival.
    reset_stats(PLAIN)  # the counters are shared by all four ports; this one has room for the stats request
    var c = client(8)
    var reqs = List[Request]()
    for i in range(12):
        reqs.append(range_req(base, i * 100, 100, "?ms=60"))
    var rs = c.request_many(reqs)
    for i in range(12):
        check_range(rs[i], i * 100, 100, "limited server " + String(i))
    assert_true(max_inflight(PLAIN) <= 3, "the server never had more than 3 open: " + String(max_inflight(PLAIN)))


def check_stale_pool(base: String) raises:
    # The server closes every pooled connection while they sit idle: the next
    # batch finds them all dead and must still answer every request once.
    var c = client(6)
    var reqs = List[Request]()
    for i in range(12):
        reqs.append(range_req(base, i * 100, 100, "?ms=50"))
    _ = c.request_many(reqs)
    reset_stats(base)
    var other = client(1)
    assert_str(other.get(base + "/dropidle").body, "dropped", "dropidle")
    var rs = c.request_many(reqs)
    for i in range(12):
        check_range(rs[i], i * 100, 100, "after the drop " + String(i))
    assert_eq(requests_served(base), 13, "the dropped connections answered nothing: one dropidle and 12 requests")
    assert_true(max_inflight(base) >= 3, "the requests of the dead connections ran on new ones side by side: " + String(max_inflight(base)))


def check_batch_limit(base: String) raises:
    var c = client(4)
    c.max_batch_bytes = 600 * 1024
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for i in range(6):
        reqs.append(range_req(base, i * 300 * 1024, 300 * 1024))
    var rs = c.request_many(reqs)
    for i in range(6):
        check_range(rs[1 + i], i * 300 * 1024, 300 * 1024, "limited batch " + String(i))


def check_deadline(base: String) raises:
    var c = client(4)
    c.total_timeout_ms = 500
    var reqs = List[Request]()
    reqs.append(plain_req(base, "/final"))
    for i in range(4):
        reqs.append(range_req(base, i * 10, 10, "?ms=3000"))
    var t0 = now_ms()
    var failed = False
    try:
        _ = c.request_many(reqs)
    except e:
        failed = True
        assert_true(String(e).startswith("TimeoutError"), "a TimeoutError: " + String(e))
    assert_true(failed, "the total deadline raises")
    assert_true(now_ms() - t0 < 2000, "within the deadline plus slack")
    c.total_timeout_ms = 0
    assert_str(c.get(base + "/final").body, "final", "the client works after a deadline")


def test_ranges_overlap_tls() raises:
    check_ranges_overlap(TLS)


def test_ranges_overlap_plain() raises:
    check_ranges_overlap(PLAIN)


def test_large_responses_tls() raises:
    check_large_responses(TLS)


def test_large_responses_plain() raises:
    check_large_responses(PLAIN)


def test_timeout_after_deadline_tls() raises:
    check_timeout_after_deadline(TLS)


def test_timeout_after_deadline_plain() raises:
    check_timeout_after_deadline(PLAIN)


def test_bodyless_stray_tls() raises:
    check_bodyless_with_stray_bytes(TLS)


def test_bodyless_stray_plain() raises:
    check_bodyless_with_stray_bytes(PLAIN)


def test_default_is_sequential_tls() raises:
    check_default_is_sequential(TLS)


def test_default_is_sequential_plain() raises:
    check_default_is_sequential(PLAIN)


def test_dribbled_tls() raises:
    check_dribbled(TLS)


def test_dribbled_plain() raises:
    check_dribbled(PLAIN)


def test_pool_reuse_tls() raises:
    check_pool_reuse(TLS)


def test_pool_reuse_plain() raises:
    check_pool_reuse(PLAIN)


def test_fallbacks_tls() raises:
    check_fallbacks(TLS)


def test_fallbacks_plain() raises:
    check_fallbacks(PLAIN)


def test_reset_tls() raises:
    check_reset_connection_is_replayed(TLS)


def test_reset_plain() raises:
    check_reset_connection_is_replayed(PLAIN)


def test_connclose_tls() raises:
    check_connclose(TLS)


def test_connclose_plain() raises:
    check_connclose(PLAIN)


def test_cookies_tls() raises:
    check_cookies(TLS)


def test_cookies_plain() raises:
    check_cookies(PLAIN)


def test_mixed_methods_tls() raises:
    check_mixed_methods(TLS)


def test_mixed_methods_plain() raises:
    check_mixed_methods(PLAIN)


def test_stalled_tls() raises:
    check_stalled_connection(TLS)


def test_stalled_plain() raises:
    check_stalled_connection(PLAIN)


def test_response_limit_tls() raises:
    check_response_limit(TLS)


def test_response_limit_plain() raises:
    check_response_limit(PLAIN)


def test_header_limit_tls() raises:
    check_header_limit(TLS)


def test_header_limit_plain() raises:
    check_header_limit(PLAIN)


def test_batch_limit_tls() raises:
    check_batch_limit(TLS)


def test_batch_limit_plain() raises:
    check_batch_limit(PLAIN)


def test_huge_content_length_tls() raises:
    check_huge_content_length(TLS)


def test_huge_content_length_plain() raises:
    check_huge_content_length(PLAIN)


def test_extra_bytes_tls() raises:
    check_extra_bytes(TLS)


def test_extra_bytes_plain() raises:
    check_extra_bytes(PLAIN)


def test_private_addresses_tls() raises:
    check_private_addresses_are_refused(TLS)


def test_private_addresses_plain() raises:
    check_private_addresses_are_refused(PLAIN)


def test_idle_list_tls() raises:
    check_idle_list(TLS)


def test_idle_list_plain() raises:
    check_idle_list(PLAIN)


def test_proxy_tls() raises:
    check_through_a_proxy(TLS)


def test_proxy_plain() raises:
    check_through_a_proxy(PLAIN)


def test_limited_server_tls() raises:
    check_server_limits_connections(CAPPED_TLS)


def test_limited_server_plain() raises:
    check_server_limits_connections(CAPPED_PLAIN)


def test_stale_pool_tls() raises:
    check_stale_pool(TLS)


def test_stale_pool_plain() raises:
    check_stale_pool(PLAIN)


def test_deadline_tls() raises:
    check_deadline(TLS)


def test_deadline_plain() raises:
    check_deadline(PLAIN)


def test_setting_is_validated() raises:
    var c = client(0)
    var failed = False
    try:
        _ = c.get(PLAIN + "/final")
    except e:
        failed = True
        assert_true(String(e).startswith("ValidationError"), "a ValidationError: " + String(e))
    assert_true(failed, "max_connections_per_host = 0 is refused")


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

    print("=== request_many over several HTTP/1.1 connections ===")
    try:
        var probe = client(1)
        _ = probe.get(PLAIN + "/final")
    except e:
        print("  SKIP: h1_peer.py is not running:", String(e))
        return

    run_test[test_ranges_overlap_tls]("HTTPS: 16 ranges overlap on 8 connections", passed, failed)
    run_test[test_ranges_overlap_plain]("HTTP: 16 ranges overlap on 8 connections", passed, failed)
    run_test[test_large_responses_tls]("HTTPS: 3 MiB responses read in several passes", passed, failed)
    run_test[test_large_responses_plain]("HTTP: 3 MiB responses read in several passes", passed, failed)
    run_test[test_timeout_after_deadline_tls]("HTTPS: pooled batch connections get their timeout back after a deadline", passed, failed)
    run_test[test_timeout_after_deadline_plain]("HTTP: pooled batch connections get their timeout back after a deadline", passed, failed)
    run_test[test_bodyless_stray_tls]("HTTPS: stray bytes after a 204 are not its body", passed, failed)
    run_test[test_bodyless_stray_plain]("HTTP: stray bytes after a 204 are not its body", passed, failed)
    run_test[test_default_is_sequential_tls]("HTTPS: default (1) is sequential on one connection", passed, failed)
    run_test[test_default_is_sequential_plain]("HTTP: default (1) is sequential on one connection", passed, failed)
    run_test[test_dribbled_tls]("HTTPS: dribbled and split responses", passed, failed)
    run_test[test_dribbled_plain]("HTTP: dribbled and split responses", passed, failed)
    run_test[test_pool_reuse_tls]("HTTPS: connections are reused by the next batch and request()", passed, failed)
    run_test[test_pool_reuse_plain]("HTTP: connections are reused by the next batch and request()", passed, failed)
    run_test[test_fallbacks_tls]("HTTPS: chunked, close-delimited, redirect, 503, 204, 304, HEAD, 1xx", passed, failed)
    run_test[test_fallbacks_plain]("HTTP: chunked, close-delimited, redirect, 503, 204, 304, HEAD, 1xx", passed, failed)
    run_test[test_reset_tls]("HTTPS: a reset connection is replayed", passed, failed)
    run_test[test_reset_plain]("HTTP: a reset connection is replayed", passed, failed)
    run_test[test_connclose_tls]("HTTPS: Connection: close replaces the connection", passed, failed)
    run_test[test_connclose_plain]("HTTP: Connection: close replaces the connection", passed, failed)
    run_test[test_cookies_tls]("HTTPS: jar cookies are sent on every request", passed, failed)
    run_test[test_cookies_plain]("HTTP: jar cookies are sent on every request", passed, failed)
    run_test[test_mixed_methods_tls]("HTTPS: a POST in the batch is sent alone, in order", passed, failed)
    run_test[test_mixed_methods_plain]("HTTP: a POST in the batch is sent alone, in order", passed, failed)
    run_test[test_stalled_tls]("HTTPS: a stalled connection is given up after timeout_ms", passed, failed)
    run_test[test_stalled_plain]("HTTP: a stalled connection is given up after timeout_ms", passed, failed)
    run_test[test_response_limit_tls]("HTTPS: max_response_bytes", passed, failed)
    run_test[test_response_limit_plain]("HTTP: max_response_bytes", passed, failed)
    run_test[test_header_limit_tls]("HTTPS: max_header_bytes", passed, failed)
    run_test[test_header_limit_plain]("HTTP: max_header_bytes", passed, failed)
    run_test[test_batch_limit_tls]("HTTPS: max_batch_bytes refetches alone", passed, failed)
    run_test[test_batch_limit_plain]("HTTP: max_batch_bytes refetches alone", passed, failed)
    run_test[test_huge_content_length_tls]("HTTPS: a huge Content-Length is refused at the header", passed, failed)
    run_test[test_huge_content_length_plain]("HTTP: a huge Content-Length is refused at the header", passed, failed)
    run_test[test_extra_bytes_tls]("HTTPS: bytes after a response are not the next response", passed, failed)
    run_test[test_extra_bytes_plain]("HTTP: bytes after a response are not the next response", passed, failed)
    run_test[test_private_addresses_tls]("HTTPS: loopback is refused by default", passed, failed)
    run_test[test_private_addresses_plain]("HTTP: loopback is refused by default", passed, failed)
    run_test[test_idle_list_tls]("HTTPS: 8 connections: slots plus idle list are reused, then expire", passed, failed)
    run_test[test_idle_list_plain]("HTTP: 8 connections: slots plus idle list are reused, then expire", passed, failed)
    run_test[test_proxy_tls]("HTTPS: a batch through a CONNECT proxy", passed, failed)
    run_test[test_proxy_plain]("HTTP: a batch through a CONNECT proxy", passed, failed)
    run_test[test_limited_server_tls]("HTTPS: a server that takes only 3 connections", passed, failed)
    run_test[test_limited_server_plain]("HTTP: a server that takes only 3 connections", passed, failed)
    run_test[test_stale_pool_tls]("HTTPS: every pooled connection closed by the server", passed, failed)
    run_test[test_stale_pool_plain]("HTTP: every pooled connection closed by the server", passed, failed)
    run_test[test_deadline_tls]("HTTPS: total deadline raises TimeoutError", passed, failed)
    run_test[test_deadline_plain]("HTTP: total deadline raises TimeoutError", passed, failed)
    run_test[test_setting_is_validated]("max_connections_per_host must be >= 1", passed, failed)

    print()
    print("Results:", passed, "passed,", failed, "failed")
    if failed > 0:
        raise Error(String(failed) + " test(s) failed")
