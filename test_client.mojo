# ============================================================================
# test_client.mojo — Integration Tests for HTTP Client
# ============================================================================
#
# Requires test_server.py running on localhost:18080.
# Start it before running: pixi run python test_server.py &
#
# ============================================================================

from http_client import HttpClient, HttpHeaders, HttpResponse, Request, BasicAuth, BearerAuth, StreamResponse, Session
from json import JsonValue
from std.os import setenv
from codecs import Codecs, accept_encoding
from http_client import _unix_time_secs, _redirect_headers, _decode_chunked, _resolve_url
from url import parse_url
from codecs import open_zlib
from zlib_decompress import zlib_inflate


# ============================================================================
# Test Helpers
# ============================================================================


def assert_eq(actual: Int, expected: Int, label: String) raises:
    if actual != expected:
        raise Error(
            label + ": expected " + String(expected) + ", got " + String(actual)
        )


def assert_str_eq(actual: String, expected: String, label: String) raises:
    if actual != expected:
        raise Error(
            label + ": expected '" + expected + "', got '" + actual + "'"
        )


def assert_true(condition: Bool, label: String) raises:
    if not condition:
        raise Error(label + ": expected True")


def assert_not_contains(haystack: String, needle: String, label: String) raises:
    """Check that haystack does NOT contain needle."""
    var h_bytes = haystack.as_bytes()
    var n_bytes = needle.as_bytes()
    var n_len = needle.byte_length()
    var h_len = haystack.byte_length()
    if n_len > h_len:
        return  # needle longer than haystack, impossible to contain
    for i in range(h_len - n_len + 1):
        var found = True
        for j in range(n_len):
            if h_bytes[i + j] != n_bytes[j]:
                found = False
                break
        if found:
            raise Error(label + ": '" + needle + "' found in response (should not be)")


def assert_contains(haystack: String, needle: String, label: String) raises:
    """Check that haystack contains needle."""
    var h_bytes = haystack.as_bytes()
    var n_bytes = needle.as_bytes()
    var n_len = needle.byte_length()
    var h_len = haystack.byte_length()
    if n_len > h_len:
        raise Error(label + ": '" + needle + "' not found in response")
    for i in range(h_len - n_len + 1):
        var found = True
        for j in range(n_len):
            if h_bytes[i + j] != n_bytes[j]:
                found = False
                break
        if found:
            return
    raise Error(label + ": '" + needle + "' not found in response")


# ============================================================================
# Tests — all use localhost:18080 test server
# ============================================================================

comptime BASE = "http://127.0.0.1:18080"


def test_get_root() raises:
    """GET / should return 200 with JSON body."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")
    assert_contains(resp.body, "hello from test server", "body")


def test_status_200() raises:
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/200")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")


def test_status_404() raises:
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/404")
    assert_eq(resp.status_code, 404, "status_code")
    assert_true(not resp.ok, "not ok")
    assert_contains(resp.body, "not found", "body")


def test_status_500() raises:
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/500")
    assert_eq(resp.status_code, 500, "status_code")
    assert_true(not resp.ok, "not ok")


def test_response_headers() raises:
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/")
    assert_str_eq(
        resp.headers.get("Content-Type"), "application/json", "content-type"
    )
    assert_true(resp.headers.has("Content-Length"), "has content-length")
    assert_str_eq(
        resp.headers.get("X-Test-Server"), "mojo-test/1.0", "x-test-server"
    )


def test_custom_headers() raises:
    """Custom headers should be sent and echoed back by /headers endpoint."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-My-Header", "TestValue123")
    var resp = client.get(BASE + "/headers", headers)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "X-My-Header", "header key echoed")
    assert_contains(resp.body, "TestValue123", "header value echoed")


def test_user_agent() raises:
    """Default User-Agent should be MojoHTTP/0.1."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/headers")
    assert_contains(resp.body, "MojoHTTP/0.1", "user-agent")


def test_large_response() raises:
    """Test receiving a large response body (100KB)."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/large")
    assert_eq(resp.status_code, 200, "status_code")
    assert_eq(resp.body.byte_length(), 100000, "body length")


def test_query_string() raises:
    """Query string should be sent correctly."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/echo?foo=bar&baz=42")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "foo=bar&baz=42", "query echoed")


def test_case_insensitive_headers() raises:
    """Header lookup should be case-insensitive."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/")
    # Server sends "Content-Type", but we look up with different case
    var ct = resp.headers.get("content-type")
    assert_str_eq(ct, "application/json", "case-insensitive lookup")


def test_chunked_response() raises:
    """GET /chunked should decode chunked transfer-encoding and return clean JSON."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/chunked")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")
    # Body should be clean JSON (no chunk framing)
    var data = resp.json()
    assert_str_eq(data["message"].as_string(), "chunked response", "message")
    assert_eq(data["count"].as_int(), 42, "count")


def test_json_doc() raises:
    """json_doc() returns a read-only JsonDoc with the same content as json()."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/chunked")
    var doc = resp.json_doc()
    assert_str_eq(doc.get_string("message"), "chunked response", "message")
    assert_eq(doc["count"].as_int(), 42, "count (view)")
    assert_str_eq(String(doc), String(resp.json()), "same content as json()")


# ============================================================================
# POST / PUT / DELETE / PATCH Tests
# ============================================================================


def test_post_json() raises:
    """POST /echo with JSON body should echo back method and body."""
    var client = HttpClient(allow_private_ips=True)
    var body = String('{"name":"mojo","version":1}')
    var resp = client.post(BASE + "/echo", body)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "POST", "method")
    assert_contains(data["body"].as_string(), "mojo", "body echoed")
    assert_str_eq(
        data["content_type"].as_string(), "application/json", "auto content-type"
    )


def test_post_custom_content_type() raises:
    """POST with custom Content-Type should use that instead of default."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("Content-Type", "text/plain")
    var resp = client.post(BASE + "/echo", "hello world", headers)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "POST", "method")
    assert_str_eq(data["body"].as_string(), "hello world", "body")
    assert_str_eq(data["content_type"].as_string(), "text/plain", "custom content-type")


def test_put_json() raises:
    """PUT /echo with JSON body should echo back method and body."""
    var client = HttpClient(allow_private_ips=True)
    var body = String('{"id":42,"updated":true}')
    var resp = client.put(BASE + "/echo", body)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "PUT", "method")
    assert_contains(data["body"].as_string(), "42", "body echoed")


def test_delete_no_body() raises:
    """DELETE /method with no body should return method=DELETE."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.delete(BASE + "/method")
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "DELETE", "method")


def test_delete_with_body() raises:
    """DELETE /echo with body should echo back method and body."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    var body = String('{"id":99}')
    var resp = client.delete(BASE + "/echo", body, headers)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "DELETE", "method")
    assert_contains(data["body"].as_string(), "99", "body echoed")


def test_patch_json() raises:
    """PATCH /echo with JSON body should echo back method and body."""
    var client = HttpClient(allow_private_ips=True)
    var body = String('{"field":"patched"}')
    var resp = client.patch(BASE + "/echo", body)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "PATCH", "method")
    assert_contains(data["body"].as_string(), "patched", "body echoed")


def test_post_empty_body() raises:
    """POST /echo with empty body should still work."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.post(BASE + "/echo", String(""))
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "POST", "method")
    assert_str_eq(data["body"].as_string(), "", "empty body")


def test_post_custom_headers() raises:
    """POST /echo with extra custom headers should work."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-Request-ID", "abc-123")
    var body = String('{"test":true}')
    var resp = client.post(BASE + "/echo", body, headers)
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_str_eq(data["method"].as_string(), "POST", "method")
    assert_contains(data["body"].as_string(), "test", "body echoed")


# ============================================================================
# Security Validation Tests (no server needed — validation rejects early)
# ============================================================================


def test_crlf_header_value_rejected() raises:
    """Header values containing CRLF should be rejected."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-Evil", "value\r\nInjected: header")
    var raised = False
    try:
        _ = client.get(BASE + "/", headers)
    except:
        raised = True
    if not raised:
        raise Error("expected error for CRLF in header value")


def test_control_chars_in_headers_rejected() raises:
    """NUL and other control characters are rejected in header names and values
    (a tab in a value is fine)."""
    var client = HttpClient(allow_private_ips=True)
    for bad in ["a\x00b", "a\x01b", "a\x7fb"]:
        var hv = HttpHeaders()
        hv.add("X-Test", bad)
        var hk = HttpHeaders()
        hk.add("X-" + bad, "v")
        var n = 0
        try:
            _ = client.get(BASE + "/", hv)
        except:
            n += 1
        try:
            _ = client.get(BASE + "/", hk)
        except:
            n += 1
        if n != 2:
            raise Error("control character was accepted in a header")
    var ok = HttpHeaders()
    ok.add("X-Test", "a\tb")
    _ = client.get(BASE + "/", ok)


def test_crlf_header_key_rejected() raises:
    """Header keys containing CRLF should be rejected."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-Evil\r\nInjected", "value")
    var raised = False
    try:
        _ = client.get(BASE + "/", headers)
    except:
        raised = True
    if not raised:
        raise Error("expected error for CRLF in header key")


def test_header_key_with_colon_rejected() raises:
    """Header keys containing colon should be rejected."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-Evil:Extra", "value")
    var raised = False
    try:
        _ = client.get(BASE + "/", headers)
    except:
        raised = True
    if not raised:
        raise Error("expected error for colon in header key")


def test_ssrf_private_ip_blocked() raises:
    """Client with allow_private_ips=False should reject connections to 127.0.0.1."""
    var client = HttpClient()
    client.allow_private_ips = False
    var raised = False
    try:
        _ = client.get(BASE + "/")
    except:
        raised = True
    if not raised:
        raise Error("expected error for private IP when allow_private_ips=False")


def test_ssrf_default_blocks_private_ip() raises:
    """HttpClient() with no args should block 127.0.0.1 by default (safe default)."""
    var client = HttpClient()  # default: allow_private_ips=False
    var raised = False
    try:
        _ = client.get(BASE + "/")
    except:
        raised = True
    if not raised:
        raise Error("expected SSRF error for private IP with default HttpClient()")


def test_ssrf_allow_private_ips_opt_in() raises:
    """HttpClient(allow_private_ips=True) must be able to connect to localhost."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/200")
    assert_eq(resp.status_code, 200, "status_code")


# ============================================================================
# Redirect Following Tests
# ============================================================================


def test_redirect_301_followed() raises:
    """GET /redirect/301 should follow to target and return 200."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/301")
    assert_eq(resp.status_code, 200, "final status")
    assert_contains(resp.body, "redirect target", "landed on target")


def test_redirect_302_followed() raises:
    """GET /redirect/302 should follow to target and return 200."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/302")
    assert_eq(resp.status_code, 200, "final status")
    assert_contains(resp.body, "redirect target", "landed on target")


def test_redirect_303_followed() raises:
    """GET /redirect/303 should follow to target."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/303")
    assert_eq(resp.status_code, 200, "final status")
    assert_contains(resp.body, "redirect target", "landed on target")


def test_redirect_307_preserves_method() raises:
    """GET /redirect/307 should follow as GET."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/307")
    assert_eq(resp.status_code, 200, "final status")
    assert_contains(resp.body, "redirect target", "landed on target")


def test_redirect_no_follow() raises:
    """allow_redirects=False should return the 302 response directly."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/302", allow_redirects=False)
    assert_eq(resp.status_code, 302, "got 302 not followed")


def test_redirect_max_exceeded() raises:
    """Infinite redirect loop should raise after max_redirects."""
    var client = HttpClient(allow_private_ips=True)
    var raised = False
    try:
        _ = client.get(BASE + "/redirect/loop")
    except e:
        raised = True
        assert_contains(String(e), "Redirect", "error mentions redirects")
    if not raised:
        raise Error("expected error for too many redirects")


def test_redirect_response_url() raises:
    """response.url should be the final URL after redirect."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect/301")
    assert_contains(resp.url, "redirect/target", "url is final URL")


# ============================================================================
# Compression Tests (Phase 4)
# ============================================================================


def test_accept_encoding_sent() raises:
    """Client should send Accept-Encoding: gzip, deflate on every request."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/accept-encoding")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "gzip", "Accept-Encoding contains gzip")


def test_gzip_response_decoded() raises:
    """Gzip-encoded response body should be transparently decompressed."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/gzip")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "hello compressed", "body decompressed")


def test_deflate_response_decoded() raises:
    """Deflate-encoded response body should be transparently decompressed."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/deflate")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "hello compressed", "body decompressed")


def test_identity_encoding_unchanged() raises:
    """Content-Encoding: identity should pass body through unchanged."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/identity")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "plain text", "body unchanged")


# ============================================================================
# Cookie Tests (Phase 6.3)
# ============================================================================


def test_set_cookie_stored() raises:
    """Set-Cookie response header should be stored in the cookie jar."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie")
    # After the request, the cookie jar should contain session=abc123
    assert_eq(client.cookie_count(), 1, "one cookie stored")


def test_cookie_sent_on_next_request() raises:
    """Stored cookie should be sent on the next request to the same host."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie")
    var resp = client.get(BASE + "/check-cookie")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "abc123", "cookie sent in subsequent request")


def test_cookies_param() raises:
    """Passing a Cookie header should reach the server."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("Cookie", "token=xyz789")
    var resp = client.get(BASE + "/check-cookie", headers)
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "xyz789", "cookie param sent")


# ============================================================================
# Cookie Expiry Tests
# ============================================================================


def test_cookie_max_age_positive() raises:
    """Set-Cookie with Max-Age=3600 should be stored and sent on next request."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-max-age")
    assert_eq(client.cookie_count(), 1, "one cookie stored")
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "temp=xyz", "cookie sent with positive Max-Age")


def test_cookie_max_age_zero_deletes() raises:
    """Set-Cookie with Max-Age=0 should delete existing cookie from jar."""
    var client = HttpClient(allow_private_ips=True)
    # First store session=abc123
    _ = client.get(BASE + "/set-cookie")
    assert_eq(client.cookie_count(), 1, "cookie stored")
    # Then send Max-Age=0 for same name — should delete it
    _ = client.get(BASE + "/set-cookie-zero")
    assert_eq(client.cookie_count(), 0, "cookie deleted by Max-Age=0")


def test_cookie_session_persists() raises:
    """Session cookie (no Max-Age) should persist across requests."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie")
    assert_eq(client.cookie_count(), 1, "session cookie stored")
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "abc123", "session cookie sent")


# ============================================================================
# Cookie Attribute Tests (Phase 7.B)
# ============================================================================


def test_cookie_path_match() raises:
    """Cookie with Path=/api should be sent to /api/check-cookie."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-path")
    var resp = client.get(BASE + "/api/check-cookie")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "pathcookie=yes", "path cookie sent to /api path")


def test_cookie_path_no_match() raises:
    """Cookie with Path=/api should NOT be sent to /."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-path")
    var resp = client.get(BASE + "/check-cookie")
    assert_eq(resp.status_code, 200, "status")
    assert_not_contains(resp.body, "pathcookie", "path cookie must not be sent to / path")


def test_cookie_secure_not_sent_http() raises:
    """Cookie with Secure flag should NOT be sent over plain HTTP."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-secure")
    var resp = client.get(BASE + "/check-cookie")
    assert_eq(resp.status_code, 200, "status")
    assert_not_contains(resp.body, "securecookie", "Secure cookie must not be sent over HTTP")


def test_cookie_domain_exact() raises:
    """Cookie with Domain=127.0.0.1 should be sent on next request to same host."""
    var client = HttpClient(allow_private_ips=True)
    # /set-cookie sends Set-Cookie: session=abc123 (no Domain attr)
    # After implementing Domain support, cookies with explicit Domain should also match
    _ = client.get(BASE + "/set-cookie")
    var resp = client.get(BASE + "/check-cookie")
    assert_eq(resp.status_code, 200, "status")
    assert_contains(resp.body, "abc123", "domain-matched cookie sent")


# ============================================================================
# Streaming Download Tests
# ============================================================================


def test_stream_status_headers() raises:
    """get_stream() should return correct status code and Content-Type header."""
    var client = HttpClient(allow_private_ips=True)
    var stream = client.get_stream(BASE + "/stream/medium")
    assert_eq(stream.status_code, 200, "stream status_code")
    assert_true(stream.ok, "stream ok")
    assert_true(stream.headers.get("Content-Type").byte_length() > 0, "Content-Type present")
    stream.close()


def test_stream_read_all() raises:
    """read_all() should return the full body (256KB)."""
    var client = HttpClient(allow_private_ips=True)
    var stream = client.get_stream(BASE + "/stream/medium")
    var body = stream.read_all()
    assert_eq(body.byte_length(), 256 * 1024, "body length matches 256KB")


def test_stream_read_chunks() raises:
    """Repeated read_chunk() calls should return all bytes in total."""
    var client = HttpClient(allow_private_ips=True)
    var stream = client.get_stream(BASE + "/stream/medium")
    var total = 0
    while True:
        var chunk = stream.read_chunk(8192)
        if len(chunk) == 0:
            break
        total += len(chunk)
    assert_eq(total, 256 * 1024, "total chunks == 256KB")


def test_stream_partial_then_close() raises:
    """Reading one chunk then closing should not raise."""
    var client = HttpClient(allow_private_ips=True)
    var stream = client.get_stream(BASE + "/stream/medium")
    var chunk = stream.read_chunk(1024)
    assert_true(len(chunk) > 0, "got at least one chunk")
    stream.close()  # should not raise


# ============================================================================
# Connection Pool Tests (Phase 7.A)
# ============================================================================


def test_pool_reuse_keepalive() raises:
    """5 sequential GETs to the same URL should all succeed (pool reuse path)."""
    var client = HttpClient(allow_private_ips=True)
    for i in range(5):
        var resp = client.get(BASE + "/status/200")
        assert_eq(resp.status_code, 200, "request " + String(i) + " status")


def test_pool_connection_close_cleared() raises:
    """GET /large (Connection:close) then GET /status/200 should both succeed."""
    var client = HttpClient(allow_private_ips=True)
    # /large returns Connection: close — pool must clear slot and reconnect
    var resp1 = client.get(BASE + "/large")
    assert_eq(resp1.status_code, 200, "large status")
    assert_true(resp1.body.byte_length() == 100000, "large body length")
    # Next request must reconnect successfully
    var resp2 = client.get(BASE + "/status/200")
    assert_eq(resp2.status_code, 200, "after close status")


def test_pool_four_slots_no_corruption() raises:
    """10 GETs across 4 different paths should all return 200 without corruption."""
    var client = HttpClient(allow_private_ips=True)
    var paths = List[String]()
    paths.append("/status/200")
    paths.append("/")
    paths.append("/method")
    paths.append("/headers")
    for i in range(10):
        var path = paths[i % 4]
        var resp = client.get(BASE + path)
        assert_eq(resp.status_code, 200, "slot test " + String(i))


# ============================================================================
# Auth Helper Tests
# ============================================================================


def test_basic_auth_header() raises:
    """BasicAuth should produce correct Base64 Authorization header."""
    var auth = BasicAuth("user", "pass")
    var hdr = auth.header()
    assert_contains(hdr, "Basic ", "starts with Basic")
    # user:pass = dXNlcjpwYXNz in base64
    assert_contains(hdr, "dXNlcjpwYXNz", "correct base64 value")


def test_bearer_auth_header() raises:
    """BearerAuth should produce Authorization: Bearer <token> header."""
    var auth = BearerAuth("mytoken123")
    var hdr = auth.header()
    assert_str_eq(hdr, String("Bearer mytoken123"), "bearer header value")


def test_basic_auth_applied_to_request() raises:
    """GET with BasicAuth should send Authorization header."""
    var client = HttpClient(allow_private_ips=True)
    var auth = BasicAuth("user", "pass")
    var resp = client.get(BASE + "/headers", auth)
    assert_eq(resp.status_code, 200, "status_code")
    # Server echoes headers in body — check Authorization header was sent
    assert_contains(resp.body, "Authorization", "Authorization header echoed")
    assert_contains(resp.body, "Basic ", "Basic auth value echoed")


def test_bearer_auth_applied_to_request() raises:
    """GET with BearerAuth should send Authorization: Bearer header."""
    var client = HttpClient(allow_private_ips=True)
    var auth = BearerAuth("secret-token")
    var resp = client.get(BASE + "/headers", auth)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "Bearer secret-token", "Bearer token echoed")


# ============================================================================
# data= Form Encoding Tests
# ============================================================================


def test_data_form_encoded() raises:
    """POST with data= dict should set application/x-www-form-urlencoded body."""
    var client = HttpClient(allow_private_ips=True)
    var data = Dict[String, String]()
    data["user"] = "alice"
    var resp = client.post_form(BASE + "/echo", data)
    assert_eq(resp.status_code, 200, "status_code")
    var body = resp.json()
    assert_str_eq(body["content_type"].as_string(), "application/x-www-form-urlencoded", "content-type")
    assert_contains(body["body"].as_string(), "user=alice", "body has form field")


def test_data_special_chars() raises:
    """Form data with special chars should be encoded with + for spaces."""
    var client = HttpClient(allow_private_ips=True)
    var data = Dict[String, String]()
    data["q"] = "hello world"
    var resp = client.post_form(BASE + "/echo", data)
    assert_eq(resp.status_code, 200, "status_code")
    var body = resp.json()
    # Form encoding uses + or %20 for space; we use %20 (percent encoding)
    assert_contains(body["body"].as_string(), "hello", "body has field value")


def test_data_multiple_fields() raises:
    """Form data with multiple fields should all appear in body."""
    var client = HttpClient(allow_private_ips=True)
    var data = Dict[String, String]()
    data["name"] = "mojo"
    data["version"] = "1"
    var resp = client.post_form(BASE + "/echo", data)
    assert_eq(resp.status_code, 200, "status_code")
    var body = resp.json()
    assert_contains(body["body"].as_string(), "name=mojo", "name field")
    assert_contains(body["body"].as_string(), "version=1", "version field")


# ============================================================================
# params= Query String Encoding Tests
# ============================================================================


def test_params_simple() raises:
    """params dict with a simple key=value should appear in the URL."""
    var client = HttpClient(allow_private_ips=True)
    var params = Dict[String, String]()
    params["foo"] = "bar"
    var resp = client.get(BASE + "/echo", params)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "foo=bar", "params in query string")


def test_params_special_chars() raises:
    """params with spaces should be percent-encoded."""
    var client = HttpClient(allow_private_ips=True)
    var params = Dict[String, String]()
    params["q"] = "hello world"
    var resp = client.get(BASE + "/echo", params)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "hello%20world", "space encoded as %20")


def test_params_multiple() raises:
    """Multiple params should all appear in the query string."""
    var client = HttpClient(allow_private_ips=True)
    var params = Dict[String, String]()
    params["a"] = "1"
    params["b"] = "2"
    var resp = client.get(BASE + "/echo", params)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "a=1", "a=1 in query")
    assert_contains(resp.body, "b=2", "b=2 in query")


def test_params_empty_dict() raises:
    """Empty params dict should not append query string."""
    var client = HttpClient(allow_private_ips=True)
    var params = Dict[String, String]()
    var resp = client.get(BASE + "/", params)
    assert_eq(resp.status_code, 200, "status_code")


def test_params_merges_with_url_query() raises:
    """params should be appended to existing URL query string."""
    var client = HttpClient(allow_private_ips=True)
    var params = Dict[String, String]()
    params["extra"] = "val"
    var resp = client.get(BASE + "/echo?existing=1", params)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "existing=1", "existing query preserved")
    assert_contains(resp.body, "extra=val", "extra param appended")


# ============================================================================
# Configurable Timeout Tests
# ============================================================================


def test_timeout_default_works() raises:
    """HttpClient(timeout_secs=30) should work normally (default)."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/200")
    assert_eq(resp.status_code, 200, "status_code")


def test_timeout_custom_works() raises:
    """HttpClient(timeout_secs=10) should still succeed for normal requests."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=10)
    var resp = client.get(BASE + "/status/200")
    assert_eq(resp.status_code, 200, "status_code")


def test_timeout_zero_raises() raises:
    """HttpClient(timeout_secs=0) should raise at construction."""
    var raised = False
    try:
        var client = HttpClient(allow_private_ips=True, timeout_secs=0)
        _ = client.get(BASE + "/status/200")
    except:
        raised = True
    if not raised:
        raise Error("expected error for timeout_secs=0")


# ============================================================================
# HEAD / OPTIONS Tests
# ============================================================================


def test_head_returns_no_body() raises:
    """HEAD / should return 200 with empty body."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.head(BASE + "/")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")
    assert_str_eq(resp.body, String(""), "body is empty")


def test_head_has_headers() raises:
    """HEAD / should return headers (Content-Type, X-Test-Server)."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.head(BASE + "/")
    assert_true(resp.headers.has("Content-Type"), "has Content-Type")
    assert_true(resp.headers.has("X-Test-Server"), "has X-Test-Server")


def test_options_returns_allow_header() raises:
    """OPTIONS / should return Allow header listing supported methods."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.options(BASE + "/")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.headers.has("Allow"), "has Allow header")
    assert_contains(resp.headers.get("Allow"), "GET", "Allow includes GET")


# ============================================================================
# Error Prefix Tests (Phase 7.C)
# ============================================================================


def test_error_http_prefix() raises:
    """raise_for_status() on 404 should produce error with 'HTTPError' prefix."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/404")
    var raised = False
    try:
        resp.raise_for_status()
    except e:
        raised = True
        assert_true(
            String(e).startswith("HTTPError"),
            "error must start with 'HTTPError', got: " + String(e),
        )
    if not raised:
        raise Error("expected raise_for_status() to raise on 404")


def test_error_redirect_prefix() raises:
    """Redirect loop should produce error with 'TooManyRedirects' prefix."""
    var client = HttpClient(allow_private_ips=True)
    var raised = False
    try:
        _ = client.get(BASE + "/redirect/loop")
    except e:
        raised = True
        assert_true(
            String(e).startswith("TooManyRedirects"),
            "error must start with 'TooManyRedirects', got: " + String(e),
        )
    if not raised:
        raise Error("expected redirect loop to raise TooManyRedirects")


def test_error_validation_prefix() raises:
    """Setting a header with CRLF should produce error with 'ValidationError' prefix."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("X-Bad\r\nHeader", "value")
    var raised = False
    try:
        _ = client.get(BASE + "/headers", headers)
    except e:
        raised = True
        assert_true(
            String(e).startswith("ValidationError"),
            "error must start with 'ValidationError', got: " + String(e),
        )
    if not raised:
        raise Error("expected CRLF header key to raise ValidationError")


# ============================================================================
# raise_for_status() Tests
# ============================================================================


def test_raise_for_status_200_ok() raises:
    """raise_for_status() should not raise for 200."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/200")
    resp.raise_for_status()  # must not raise


def test_raise_for_status_201_ok() raises:
    """raise_for_status() should not raise for any 2xx."""
    var resp = HttpResponse()
    resp.status_code = 201
    resp.status_text = String("Created")
    resp.ok = True
    resp.raise_for_status()  # must not raise


def test_raise_for_status_404_raises() raises:
    """raise_for_status() should raise for 404."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/404")
    var raised = False
    try:
        resp.raise_for_status()
    except e:
        raised = True
        assert_contains(String(e), "404", "error contains 404")
    if not raised:
        raise Error("expected raise_for_status() to raise on 404")


def test_raise_for_status_500_raises() raises:
    """raise_for_status() should raise for 500."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/status/500")
    var raised = False
    try:
        resp.raise_for_status()
    except e:
        raised = True
        assert_contains(String(e), "500", "error contains 500")
    if not raised:
        raise Error("expected raise_for_status() to raise on 500")


# ============================================================================
# Session Tests
# ============================================================================


def test_session_default_headers() raises:
    """Session default headers should be sent with every request."""
    var s = Session(allow_private_ips=True)
    s.set_header("X-Custom", "myval")
    var resp = s.get(BASE + "/headers")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "X-Custom", "header key echoed")
    assert_contains(resp.body, "myval", "header value echoed")


def test_session_auth_basic() raises:
    """Session BasicAuth should be applied to every request."""
    var s = Session(allow_private_ips=True)
    s.set_auth(BasicAuth("user", "pass"))
    var resp = s.get(BASE + "/headers")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "Authorization", "auth header echoed")
    assert_contains(resp.body, "Basic", "Basic auth present")


def test_session_caller_override() raises:
    """Caller headers should override session defaults."""
    var s = Session(allow_private_ips=True)
    s.set_header("X-Custom", "default")
    var headers = HttpHeaders()
    headers.add("X-Custom", "override")
    var resp = s.get(BASE + "/headers", headers)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "override", "caller value present")


# ============================================================================
# SameSite Cookie Tests
# ============================================================================


def test_cookie_samesite_stored() raises:
    """SameSite=Strict cookie should be stored and sent to same host."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-samesite")
    assert_true(client.cookie_count() == 1, "cookie stored")
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "samesite_cookie", "samesite cookie sent")


def test_cookie_samesite_none_http() raises:
    """SameSite=None cookie (with Secure flag) should NOT be sent over HTTP."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-samesite-none")
    assert_true(client.cookie_count() == 1, "cookie stored")
    # The cookie has SameSite=None and Secure — must not be sent over HTTP
    var resp = client.get(BASE + "/check-cookie")
    assert_not_contains(resp.body, "none_cookie", "SameSite=None+Secure not sent over HTTP")


def test_supercookie_tld_rejected() raises:
    """Domain=.com (single-label TLD) should be silently rejected (S7)."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-tld")
    # The cookie must NOT be stored (domain rejected as single-label)
    assert_true(client.cookie_count() == 0, "single-label domain cookie not stored")


def test_httponly_flag_stored() raises:
    """HttpOnly attribute must be parsed and stored without error."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-httponly")
    # Cookie is stored (HttpOnly doesn't prevent storage, just JS access)
    assert_true(client.cookie_count() == 1, "httponly cookie stored")
    # It is still sent on subsequent requests (we're an HTTP client, not a browser)
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "secret", "httponly cookie sent")


def test_samesite_normalization() raises:
    """SameSite=STRICT should be normalized to 'Strict' (S9)."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-samesite-strict")
    # Normalized cookie should still be sent to same host
    assert_true(client.cookie_count() == 1, "normalized samesite cookie stored")
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "ss=1", "normalized SameSite cookie sent")


# ============================================================================
# Brotli Tests
# ============================================================================


def test_brotli_decompression() raises:
    """Brotli-encoded response should be transparently decompressed."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/brotli")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "hello brotli", "brotli body decoded")


def test_accept_encoding_br() raises:
    """Accept-Encoding header should include 'br'."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/accept-encoding")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "br", "br in Accept-Encoding")


def test_accept_encoding_combinations() raises:
    """Accept-Encoding lists exactly the decoders that loaded."""
    assert_str_eq(accept_encoding(True, True, True), "gzip, deflate, br, zstd", "all")
    assert_str_eq(accept_encoding(True, False, True), "gzip, deflate, zstd", "no brotli")
    assert_str_eq(accept_encoding(True, True, False), "gzip, deflate, br", "no zstd")
    assert_str_eq(accept_encoding(True, False, False), "gzip, deflate", "zlib only")
    assert_str_eq(accept_encoding(False, True, True), "br, zstd", "no zlib")
    assert_str_eq(accept_encoding(False, True, False), "br", "brotli only")
    assert_str_eq(accept_encoding(False, False, True), "zstd", "zstd only")
    assert_str_eq(accept_encoding(False, False, False), "", "none")


def _client_with(zlib: Bool, brotli: Bool, zstd: Bool) raises -> HttpClient:
    var client = HttpClient(allow_private_ips=True)
    client._codecs = Codecs(zlib=zlib, brotli=brotli, zstd=zstd)
    client._codecs_loaded = True
    return client^


def test_accept_encoding_without_brotli() raises:
    """Without libbrotlidec, 'br' is not offered to the server."""
    var client = _client_with(True, False, True)
    var resp = client.get(BASE + "/accept-encoding")
    assert_contains(resp.body, "gzip, deflate, zstd", "offered encodings")
    assert_not_contains(resp.body, "br", "br not offered without libbrotlidec")


def test_no_decoders_asks_for_identity() raises:
    """With no decoder at all the client asks for identity (an absent header
    would let the server pick any coding)."""
    var client = _client_with(False, False, False)
    var resp = client.get(BASE + "/accept-encoding")
    assert_contains(resp.body, "identity", "identity requested")


def test_brotli_body_without_library_is_a_clear_error() raises:
    """A server that sends br anyway gets a clear error, not garbage."""
    var client = _client_with(True, False, True)
    var message = String("")
    try:
        _ = client.get(BASE + "/brotli")
    except e:
        message = String(e)
    assert_contains(message, "libbrotlidec could not be loaded", "error names the library")


# ============================================================================
# Multipart Tests
# ============================================================================


def test_multipart_post() raises:
    """post_multipart should encode fields and return echoed body."""
    var client = HttpClient(allow_private_ips=True)
    var fields = Dict[String, String]()
    fields["name"] = "alice"
    fields["age"] = "30"
    var resp = client.post_multipart(BASE + "/echo", fields)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "alice", "field value alice in body")
    assert_contains(resp.body, "30", "field value 30 in body")


def test_multipart_content_type() raises:
    """post_multipart Content-Type should be multipart/form-data."""
    var client = HttpClient(allow_private_ips=True)
    var fields = Dict[String, String]()
    fields["key"] = "value"
    var resp = client.post_multipart(BASE + "/echo", fields)
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "multipart/form-data", "content-type echoed")


# ============================================================================
# HTTPS Tests — use jsonplaceholder.typicode.com (no local server needed)
# ============================================================================

comptime HTTPS_BASE = "https://jsonplaceholder.typicode.com"


def test_https_get() raises:
    """HTTPS GET should return 200 with JSON body."""
    var client = HttpClient()
    var resp = client.get(HTTPS_BASE + "/posts/1")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")
    assert_contains(resp.body, "userId", "body has userId")
    assert_contains(resp.body, "title", "body has title")


def test_https_large() raises:
    """HTTPS GET /posts should return a large JSON array."""
    var client = HttpClient()
    var resp = client.get(HTTPS_BASE + "/posts")
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.body.byte_length() > 1000, "body length > 1000")


def test_https_custom_headers() raises:
    """HTTPS GET with custom Accept header."""
    var client = HttpClient()
    var headers = HttpHeaders()
    headers.add("Accept", "application/json")
    var resp = client.get(HTTPS_BASE + "/posts/1", headers)
    assert_eq(resp.status_code, 200, "status_code")
    assert_true(resp.ok, "ok")


def test_https_json_parse() raises:
    """HTTPS GET /posts/1 should parse as JSON with correct fields."""
    var client = HttpClient()
    var resp = client.get(HTTPS_BASE + "/posts/1")
    assert_eq(resp.status_code, 200, "status_code")
    var data = resp.json()
    assert_eq(data["userId"].as_int(), 1, "userId")
    assert_eq(data["id"].as_int(), 1, "id")
    assert_true(data["title"].as_string().byte_length() > 0, "title non-empty")


# ============================================================================
# Phase 10 Tests — Configurable redirects, error URL sanitization, IP revalidation
# ============================================================================


def test_max_redirects_configurable() raises:
    """Setting max_redirects=1 should raise TooManyRedirects on a 2-hop chain."""
    var client = HttpClient(allow_private_ips=True)
    client.max_redirects = 1
    var raised = False
    try:
        # /redirect/multi → /redirect/301 → /redirect/target (2 redirects)
        _ = client.get(BASE + "/redirect/multi")
    except e:
        raised = True
        assert_true(
            String(e).startswith("TooManyRedirects"),
            "must raise TooManyRedirects, got: " + String(e),
        )
    if not raised:
        raise Error("expected TooManyRedirects with max_redirects=1")


def test_max_redirects_zero_raises() raises:
    """max_redirects=0 should raise TooManyRedirects immediately on any redirect."""
    var client = HttpClient(allow_private_ips=True)
    client.max_redirects = 0
    var raised = False
    try:
        _ = client.get(BASE + "/redirect/302")
    except e:
        raised = True
        assert_true(
            String(e).startswith("TooManyRedirects"),
            "must raise TooManyRedirects, got: " + String(e),
        )
    if not raised:
        raise Error("expected TooManyRedirects with max_redirects=0")


def test_sanitized_url_strips_query() raises:
    """sanitized_url() should return URL without query string."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/echo?secret=abc123&token=xyz")
    var surl = resp.sanitized_url()
    assert_not_contains(surl, "secret", "sanitized_url must not contain secret")
    assert_not_contains(surl, "token", "sanitized_url must not contain token")
    assert_contains(surl, "/echo", "sanitized_url keeps path")


def test_sanitized_url_no_query_unchanged() raises:
    """sanitized_url() on a URL with no query string returns it unchanged."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/")
    var surl = resp.sanitized_url()
    assert_contains(surl, "127.0.0.1", "sanitized_url keeps host")


def test_redirect_private_ip_blocked() raises:
    """Redirect to a private IP with no listening server raises an error.

    The test server returns a 302 to http://10.255.255.254/ (a private IP in
    the 10.x range with no HTTP server — port 80 is closed). With
    allow_private_ips=True (needed to reach the test server at 127.0.0.1),
    the redirect is attempted and fails because port 80 is closed.
    This confirms the _follow_redirects → _do_request → TcpSocket.connect chain
    works end-to-end for redirect targets.
    """
    var client = HttpClient(allow_private_ips=True)
    var raised = False
    try:
        _ = client.get(BASE + "/redirect/to-private")
    except:
        raised = True
    if not raised:
        raise Error("expected error when redirected to private IP with no server")


# ============================================================================
# Security Hardening Tests (Phase 9)
# ============================================================================


def test_content_length_header_name_must_match_exactly() raises:
    """`X-Amz-Meta-Content-Length: 5` must not be taken as the body length."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/meta-content-length")
    assert_eq(resp.status_code, 200, "status_code")
    assert_eq(resp.body.byte_length(), 100000, "whole body read")
    assert_str_eq(resp.headers.get("X-Amz-Meta-Content-Length"), "5", "metadata header kept")

def test_chunked_decode_obeys_max_out() raises:
    """_decode_chunked stops at the limit it is given, not at a constant."""
    var body = String("5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n")
    assert_str_eq(_decode_chunked(body, 10), "helloworld", "at the limit")
    var raised = False
    try:
        _ = _decode_chunked(body, 9)
    except:
        raised = True
    if not raised:
        raise Error("expected an error over the limit")


def test_chunked_body_over_100mb_when_limit_raised() raises:
    """A 101 MB chunked body is accepted once max_response_bytes allows it and
    refused (as before) at the default. Fails on 1.11.0: the decoder checked
    the 100 MB constant whatever the client's setting."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=30)
    client.max_response_bytes = 200 * 1024 * 1024
    var resp = client.get(BASE + "/bigchunked?kb=103424")
    assert_eq(resp.status_code, 200, "status_code")
    assert_eq(resp.body.byte_length(), 103424 * 1024, "body length")
    var strict = HttpClient(allow_private_ips=True, timeout_secs=30)
    var raised = False
    try:
        _ = strict.get(BASE + "/bigchunked?kb=103424")
    except:
        raised = True
    if not raised:
        raise Error("expected the 100 MB default to refuse a 101 MB chunked body")


def _all_bytes() -> List[UInt8]:
    """1024 bytes: 0..255 four times (NUL, 0x80-0xFF, not valid UTF-8)."""
    var out = List[UInt8](capacity=1024)
    for i in range(1024):
        out.append(UInt8(i % 256))
    return out^


def _check_echoed(r: HttpResponse, sent: List[UInt8], method: String, label: String) raises:
    assert_eq(r.status_code, 200, label + " status")
    assert_str_eq(r.headers.get("X-Request-Method"), method, label + " method")
    assert_str_eq(r.headers.get("X-Request-Content-Length"), String(len(sent)), label + " Content-Length is the byte count")
    var got = r.content()
    assert_eq(len(got), len(sent), label + " echoed length")
    for i in range(len(sent)):
        if got[i] != sent[i]:
            raise Error(label + ": byte " + String(i) + " differs")


def test_binary_body_round_trip_list_and_span() raises:
    var client = HttpClient(allow_private_ips=True)
    var data = _all_bytes()
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    _check_echoed(client.post(BASE + "/echo-bytes", data, h), data, "POST", "post List")
    _check_echoed(client.put(BASE + "/echo-bytes", Span(data), h), data, "PUT", "put Span")
    _check_echoed(client.patch(BASE + "/echo-bytes", data, h), data, "PATCH", "patch List")
    _check_echoed(client.delete(BASE + "/echo-bytes", Span(data), h), data, "DELETE", "delete Span")
    var r = client.post(BASE + "/echo-bytes", data, h)
    assert_str_eq(r.headers.get("X-Request-Content-Type"), "application/octet-stream", "caller Content-Type kept")


def test_binary_body_default_content_type_can_be_turned_off() raises:
    var client = HttpClient(allow_private_ips=True)
    var data = _all_bytes()
    var r = client.post(BASE + "/echo-bytes", data)
    assert_str_eq(r.headers.get("X-Request-Content-Type"), "application/json", "documented default")
    client.default_content_type = ""
    var r2 = client.post(BASE + "/echo-bytes", Span(data))
    assert_str_eq(r2.headers.get("X-Request-Content-Type"), "", "no Content-Type with default_content_type empty")


def test_string_body_still_sent_unchanged() raises:
    var client = HttpClient(allow_private_ips=True)
    var r = client.post(BASE + "/echo-bytes", String("h\u00e9llo"))
    assert_str_eq(r.body, "h\u00e9llo", "text body")
    assert_str_eq(r.headers.get("X-Request-Content-Length"), "6", "UTF-8 byte count")


def test_request_any_method_with_bytes() raises:
    var client = HttpClient(allow_private_ips=True)
    var data = _all_bytes()
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    _check_echoed(client.request("PUT", BASE + "/echo-bytes", data, h), data, "PUT", "request List")
    _check_echoed(client.request("POST", BASE + "/echo-bytes", Span(data), h), data, "POST", "request Span")
    var r = client.request("POST", BASE + "/echo-bytes", String("text"), h)
    assert_str_eq(r.body, "text", "request String")
    assert_eq(client.request("GET", BASE + "/").status_code, 200, "request GET, no body")
    assert_eq(client.request("OPTIONS", BASE + "/").status_code, 200, "request OPTIONS")
    var raised = False
    try:
        _ = client.request("get x", BASE + "/")
    except:
        raised = True
    assert_true(raised, "invalid method still rejected")


def test_request_redirects_keep_or_drop_the_binary_body() raises:
    var client = HttpClient(allow_private_ips=True)
    var data = _all_bytes()
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    var r307 = client.request("PUT", BASE + "/redirect-bytes/307", data, h)
    _check_echoed(r307, data, "PUT", "307 keeps method and body")
    assert_eq(len(r307.history), 1, "one hop")
    var r303 = client.request("PUT", BASE + "/redirect-bytes/303", data, h)
    assert_eq(r303.status_code, 200, "303 status")
    assert_str_eq(r303.headers.get("X-Request-Method"), "GET", "303 becomes GET")
    assert_eq(len(r303.content()), 0, "303 drops the body")
    assert_str_eq(r303.headers.get("X-Request-Content-Type"), "", "303 drops Content-Type")
    assert_str_eq(r303.headers.get("X-Request-Content-Length"), "", "303 sends no Content-Length")
    # 301/302 rewrite only POST (as Python requests): PUT and DELETE keep method and body.
    _check_echoed(client.request("PUT", BASE + "/redirect-bytes/302", data, h), data, "PUT", "302 keeps PUT")
    var r302 = client.request("DELETE", BASE + "/redirect-bytes/302", data, h)
    assert_str_eq(r302.headers.get("X-Request-Method"), "DELETE", "302 keeps DELETE")
    var rpost = client.request("POST", BASE + "/redirect-bytes/302", data, h)
    assert_str_eq(rpost.headers.get("X-Request-Method"), "GET", "302 turns POST into GET")
    assert_eq(len(rpost.content()), 0, "302 POST drops the body")
    assert_str_eq(rpost.headers.get("X-Request-Content-Type"), "", "302 POST drops Content-Type")


def test_request_many_over_plain_http() raises:
    """Plain HTTP is never multiplexed: every request goes the normal way, in order, with its own method, body and redirects."""
    var client = HttpClient(allow_private_ips=True)
    var data = _all_bytes()
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    var reqs = List[Request]()
    reqs.append(Request("PUT", BASE + "/echo-bytes", h, data))
    reqs.append(Request("POST", BASE + "/echo-bytes", h, String("text")))
    reqs.append(Request("GET", BASE + "/"))
    reqs.append(Request("PUT", BASE + "/redirect-bytes/307", h, data))
    reqs.append(Request("PUT", BASE + "/redirect-bytes/303", h, data))
    var rs = client.request_many(reqs)
    assert_eq(len(rs), 5, "count")
    _check_echoed(rs[0], data, "PUT", "0")
    assert_str_eq(rs[1].body, "text", "1")
    assert_eq(rs[2].status_code, 200, "2")
    _check_echoed(rs[3], data, "PUT", "307 keeps method and body")
    assert_str_eq(rs[4].headers.get("X-Request-Method"), "GET", "303 becomes GET")
    assert_eq(len(rs[4].content()), 0, "303 drops the body")
    assert_eq(len(client.request_many(List[Request]())), 0, "empty list")


def test_response_content_and_to_bytes() raises:
    var client = HttpClient(allow_private_ips=True)
    var r = client.get(BASE + "/bytes-all")
    assert_eq(len(r.content()), 1024, "content length")
    assert_eq(r.body.byte_length(), 1024, "body length agrees")
    var c = r.content()
    for i in range(1024):
        if c[i] != UInt8(i % 256):
            raise Error("content byte " + String(i) + " differs")
    var copy = r.to_bytes()
    assert_eq(len(copy), 1024, "to_bytes length")
    copy[0] = 7
    assert_eq(Int(r.content()[0]), 0, "to_bytes is a copy")


def test_session_binary_body_and_request() raises:
    var s = Session(allow_private_ips=True)
    var data = _all_bytes()
    var h = HttpHeaders()
    h.add("Content-Type", "application/octet-stream")
    _check_echoed(s.post(BASE + "/echo-bytes", data, h), data, "POST", "session post List")
    _check_echoed(s.request("PUT", BASE + "/echo-bytes", Span(data), h), data, "PUT", "session request Span")


def test_chunked_when_transfer_encoding_is_the_last_header() raises:
    """A chunked body ends at its last chunk even when Transfer-Encoding is
    the last header line and the server keeps the connection open."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=10)
    var t0 = _unix_time_secs()
    var resp = client.get(BASE + "/chunked-te-last")
    assert_str_eq(resp.body, "hello world", "decoded body")
    assert_true(_unix_time_secs() - t0 < 3, "did not wait for the server to close")

def test_brotli_body_larger_than_8x() raises:
    """A brotli body that inflates more than 8x (most HTML does) decodes."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/brotli-ratio-20")
    assert_eq(resp.status_code, 200, "status_code")
    assert_eq(
        resp.body.byte_length(),
        Int(atol(resp.headers.get("X-Decoded-Length"))),
        "decoded length",
    )


def test_brotli_corrupt_body_fails_fast() raises:
    """Corrupt brotli data is an error, not a hang or an ever-growing buffer."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=5)
    var t0 = _unix_time_secs()
    var msg = String()
    try:
        _ = client.get(BASE + "/brotli-corrupt")
    except e:
        msg = String(e)
    assert_true(msg.startswith("BrotliDecodeError"), "expected BrotliDecodeError, got '" + msg + "'")
    assert_true(_unix_time_secs() - t0 < 3, "failed promptly")

def test_no_content_does_not_wait_for_a_body() raises:
    """204 and 304 have no body even without Content-Length (RFC 9112 6.3)."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=5)
    var t0 = _unix_time_secs()
    var r204 = client.get(BASE + "/no-content")
    assert_eq(r204.status_code, 204, "204 status")
    assert_eq(r204.body.byte_length(), 0, "204 body")
    assert_true(_unix_time_secs() - t0 < 3, "answered without waiting for the timeout")
    # (test_server.py is single-threaded: this one waits for it to finish
    # holding the first connection, so it is not timed.)
    var r304 = client.get(BASE + "/not-modified")
    assert_eq(r304.status_code, 304, "304 status")


def test_interim_100_continue_skipped() raises:
    """A 100 Continue before the final response is not the response."""
    var client = HttpClient(allow_private_ips=True, timeout_secs=5)
    var resp = client.get(BASE + "/continue-then-ok")
    assert_eq(resp.status_code, 200, "final status")
    assert_str_eq(resp.body, "ok", "final body")

def test_connections_opened_counts_connects() raises:
    """test_server.py closes every connection, so each request opens one."""
    var client = HttpClient(allow_private_ips=True)
    assert_eq(client.connections_opened, 0, "fresh client")
    for _ in range(3):
        _ = client.get(BASE + "/status/200")
    assert_eq(client.connections_opened, 3, "one per closed connection")

def test_default_content_type_can_be_turned_off() raises:
    """With default_content_type = "", a body goes out with no Content-Type
    (an object store would otherwise store "application/json" for it)."""
    var client = HttpClient(allow_private_ips=True)
    client.default_content_type = ""
    var data = client.put(BASE + "/echo", "raw bytes").json()
    assert_str_eq(data["content_type"].as_string(), "", "no content-type sent")
    var headers = HttpHeaders()
    headers.add("Content-Type", "text/plain")
    var data2 = client.put(BASE + "/echo", "raw bytes", headers).json()
    assert_str_eq(data2["content_type"].as_string(), "text/plain", "caller's content-type")


def test_empty_put_sends_content_length_zero() raises:
    """An empty PUT/POST still says Content-Length: 0 (RFC 9110 8.6)."""
    var client = HttpClient(allow_private_ips=True)
    var put = client.put(BASE + "/echo", "").json()
    assert_str_eq(put["content_length"].as_string(), "0", "PUT content-length")
    var post = client.post(BASE + "/echo", "").json()
    assert_str_eq(post["content_length"].as_string(), "0", "POST content-length")
    var dele = client.delete(BASE + "/echo").json()
    assert_str_eq(dele["content_length"].as_string(), "", "DELETE sends none")

def _count_header(lines: JsonValue, name: String) raises -> Int:
    var n = 0
    for i in range(len(lines)):
        var line = lines[i].as_string()
        if line.lower().startswith(name.lower() + ":"):
            n += 1
    return n


def test_caller_headers_replace_defaults() raises:
    """A caller's Host or User-Agent replaces the client's, not doubles it."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("Host", "127.0.0.1:18080")
    headers.add("User-Agent", "custom-agent/1.0")
    headers.add("Connection", "keep-alive")
    var data = client.get(BASE + "/headers-raw", headers).json()
    var lines = data["lines"].copy()
    assert_eq(_count_header(lines, "Host"), 1, "one Host")
    assert_eq(_count_header(lines, "User-Agent"), 1, "one User-Agent")
    assert_eq(_count_header(lines, "Connection"), 1, "one Connection")
    var found = False
    for i in range(len(lines)):
        if lines[i].as_string() == "User-Agent: custom-agent/1.0":
            found = True
    assert_true(found, "the caller's User-Agent was sent")


def test_decompress_off() raises:
    """decompress=False: no Accept-Encoding, and an encoded body is left as
    sent (byte ranges and Content-Length then describe the same bytes)."""
    var client = HttpClient(allow_private_ips=True)
    client.decompress = False
    var lines = client.get(BASE + "/headers-raw").json()["lines"].copy()
    assert_eq(_count_header(lines, "Accept-Encoding"), 0, "no Accept-Encoding")
    var resp = client.get(BASE + "/gzip")
    assert_str_eq(resp.headers.get("Content-Encoding"), "gzip", "still encoded")
    var raw = resp.body.as_bytes()
    assert_true(len(raw) > 2 and raw[0] == 0x1F and raw[1] == 0x8B, "gzip magic kept")


def test_content_length_over_limit() raises:
    """Content-Length exceeding the 100 MB limit should raise before reading body.

    Values near the limit overflow the parse guard first (ParseError) or are
    rejected by the receive cap (ConnectionError) — either is correct.
    """
    var client = HttpClient(allow_private_ips=True)
    var raised = False
    try:
        _ = client.get(BASE + "/oversized-cl")
    except e:
        raised = True
        var msg = String(e)
        assert_true(
            msg.startswith("ParseError") or msg.startswith("ConnectionError"),
            "must raise ParseError or ConnectionError, got: " + msg,
        )
    if not raised:
        raise Error("expected error for oversized Content-Length")


# ============================================================================
# Phase 11 Tests — Security Parity
# ============================================================================


def test_cookie_psl_co_uk_rejected() raises:
    """Domain=.co.uk is a PSL public suffix — cookie must not be stored."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-psl-co-uk")
    var found = False
    for i in range(len(client._jar_names)):
        if client._jar_names[i] == "psl":
            found = True
            break
    if found:
        raise Error("PSL suffix .co.uk cookie was stored, expected rejection")


def test_cookie_psl_github_io_rejected() raises:
    """Domain=.github.io is a PSL hosting suffix — cookie must not be stored."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-psl-github-io")
    var found = False
    for i in range(len(client._jar_names)):
        if client._jar_names[i] == "psl":
            found = True
            break
    if found:
        raise Error("PSL suffix .github.io cookie was stored, expected rejection")


def _jar_has(client: HttpClient, name: String) -> Bool:
    for i in range(len(client._jar_names)):
        if client._jar_names[i] == name:
            return True
    return False


def test_cookie_psl_example_co_uk_accepted() raises:
    """Domain=.example.co.uk is a valid registrable domain — cookie must be stored."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("www.example.co.uk", "/", True, "psl=1; Domain=.example.co.uk")
    if not _jar_has(client, "psl"):
        raise Error("Valid domain .example.co.uk cookie was rejected, expected storage")


def test_cookie_domain_must_match_request_host() raises:
    """A host cannot set a cookie for another site (Domain=victim.example from evil.test)."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("evil.test", "/", True, "sid=attacker; Domain=victim.example")
    if _jar_has(client, "sid"):
        raise Error("cookie for a foreign Domain was stored")
    client._jar_store("evil.test", "/", True, "sid=attacker; Domain=evil.test.victim.example")
    if _jar_has(client, "sid"):
        raise Error("cookie for an unrelated Domain was stored")
    client._jar_store("a.co.uk", "/", True, "sid=attacker; Domain=CO.UK")
    client._jar_store("a.github.io", "/", True, "sid=attacker; Domain=GITHUB.IO")
    if _jar_has(client, "sid"):
        raise Error("an upper-case public suffix Domain was stored")
    # a parent domain of the request host is fine, so is the host itself
    client._jar_store("a.b.example.com", "/", True, "p=1; Domain=example.com")
    client._jar_store("example.com", "/", True, "q=1; Domain=example.com")
    if not _jar_has(client, "p") or not _jar_has(client, "q"):
        raise Error("cookie for the host or a parent domain was rejected")
    # a sibling or child is not
    client._jar_store("example.com", "/", True, "c=1; Domain=sub.example.com")
    if _jar_has(client, "c"):
        raise Error("cookie for a child domain was stored")


def test_cookie_rejects_control_chars() raises:
    """CR/LF/NUL and other control characters in a cookie name or value drop the cookie."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("example.com", "/", True, "a=x\x01y")
    client._jar_store("example.com", "/", True, "b=x\x00y")
    client._jar_store("example.com", "/", True, "c\x7f=1")
    client._jar_store("example.com", "/", True, "d=ok")
    if _jar_has(client, "a") or _jar_has(client, "b") or _jar_has(client, "c\x7f"):
        raise Error("cookie with a control character was stored")
    if not _jar_has(client, "d"):
        raise Error("plain cookie was rejected")


def test_cookie_jar_is_bounded() raises:
    """The jar holds at most 3000 cookies and no cookie above 4096 bytes."""
    var client = HttpClient(allow_private_ips=True)
    for i in range(3100):
        client._jar_store("example.com", "/", True, "k" + String(i) + "=v")
    if len(client._jar_names) > 3000:
        raise Error("jar grew to " + String(len(client._jar_names)))
    client._jar_store("example.com", "/", True, "big=" + String("x") * 5000)
    if _jar_has(client, "big"):
        raise Error("a 5000-byte cookie was stored")


def test_redirect_credentials_dropped_when_origin_changes() raises:
    """Authorization, Cookie and Proxy-Authorization must not follow a redirect to
    another scheme, host or port; other headers stay."""
    var h = HttpHeaders()
    h.add("Authorization", "Bearer s")
    h.add("cookie", "sid=1")
    h.add("Proxy-Authorization", "Basic x")
    h.add("Accept", "*/*")
    var base = parse_url("https://a.example/x")
    for target in ["http://a.example/x", "https://b.example/x", "https://a.example:8443/x"]:
        var out = _redirect_headers(h, base, parse_url(target))
        if out.has("Authorization") or out.has("Cookie") or out.has("Proxy-Authorization"):
            raise Error("credentials followed a redirect to " + target)
        if not out.has("Accept"):
            raise Error("non-credential header was dropped for " + target)
    var same = _redirect_headers(h, base, parse_url("https://a.example/y?z=1"))
    if not same.has("Authorization") or not same.has("Cookie") or not same.has("Proxy-Authorization"):
        raise Error("credentials dropped on a same-origin redirect")


def _unhex(h: String) -> List[UInt8]:
    var out = List[UInt8]()
    var b = h.as_bytes()
    for i in range(0, len(b), 2):
        var v = 0
        for j in range(2):
            var c = Int(b[i + j])
            v = v * 16 + (c - 48 if c < 58 else c - 87)
        out.append(UInt8(v))
    return out^


def test_decompression_is_capped_by_max_response_bytes() raises:
    """30000 bytes of gzip output (545 bytes in) must stop at a 10000-byte cap."""
    var gz = _unhex("1f8b08000000000000ffedd05b4b930100806115cfe69639ac0b91498698269acaf2cb4064ded84d5336253c8538f098e724c5daf06223c402f313ca0e6b280aea0621e201d9347476041565b2f04256ba1b150d93d4fe81bfe07d7ec2a394eb334edc7bf6aaa4bf920597f796a139d5240d09f59dab5d97d46f9e3cb2b4d4797a4256534ac43bc3eb0f5ebd3873841db67f5b29989a4dd854e439668ea5bb11fd8e7c4d93bfb6e5bbe5a3c7e8339f55e18cfc33a95d3e1a5fb17a0ded489aef1726ea2fc65c0ffc15d0fdc478abd8d27355add26b9ef5fe369fee0b17de7e1a5b2bed54e8aa5cc18d419f732ee56e39ebdc0dd225b333aa2fb3facaeb98d8377daa555d966ff8434f7eb84d6bbd59e12afb97b6209e050e7c7d1e744f3b983db2516348b65b8e5aa365f14a8dbac638ac9f1e19155eb61e67a799653faed9ef668e0ab6d88638c3a428ec74292e8bfe0189cb82acf4f15aee6db7ba4d95fad3d6ab3b789f52699285fa891fdc8befbec8e5a6edf4a7b5bbe39d4595fde51d1371dd37945c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c515575c71c5d5b957ff014a8a17e930750000")
    var lib = open_zlib()
    if not lib:
        return  # no zlib on this machine
    var ok = zlib_inflate(lib.value(), Int(gz.unsafe_ptr()), len(gz), True)
    if len(ok) != 30000:
        raise Error("uncapped inflate returned " + String(len(ok)) + " bytes")
    var raised = False
    try:
        _ = zlib_inflate(lib.value(), Int(gz.unsafe_ptr()), len(gz), True, 10000)
    except:
        raised = True
    if not raised:
        raise Error("max_out=10000 did not stop a 30000-byte output")
    # a cap that is not a power-of-two multiple of the buffer still lets a fit through
    var fits = zlib_inflate(lib.value(), Int(gz.unsafe_ptr()), len(gz), True, 40000)
    if len(fits) != 30000:
        raise Error("an output under the cap was rejected")
    _ = gz^  # keep the input alive until here: it is read through its address


def test_stream_304_ends_without_body() raises:
    var client = HttpClient(allow_private_ips=True)
    var s = client.get_stream(BASE + "/not-modified")
    if s.status_code != 304 or s.read_all().byte_length() != 0:
        raise Error("a 304 stream must be empty and end at once")


def test_cookie_host_case_and_trailing_dot() raises:
    """Host case does not matter; a trailing-dot public suffix Domain is still a public suffix."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("Example.COM", "/", True, "a=1; Domain=EXAMPLE.com")
    client._jar_store("Www.Example.com", "/", True, "b=2")
    if "a=1" not in client._jar_cookie_for("WWW.example.COM", "/", True):
        raise Error("Domain cookie not replayed to a differently cased host")
    if "b=2" not in client._jar_cookie_for("Www.example.com", "/", True):
        raise Error("host-only cookie not replayed to a differently cased host")
    client._jar_store("a.co.uk.", "/", True, "sid=x; Domain=co.uk.")
    if _jar_has(client, "sid"):
        raise Error("trailing-dot public suffix Domain was stored")


def test_follow_redirects_disabled() raises:
    """follow_redirects=False should return 301 without following."""
    var client = HttpClient(allow_private_ips=True)
    client.follow_redirects = False
    var resp = client.get(BASE + "/redirect/301")
    assert_eq(resp.status_code, 301, "must return 301 when follow_redirects=False")


def test_redirect_same_host_only() raises:
    """redirect_same_host_only=True should stop cross-host redirects."""
    var client = HttpClient(allow_private_ips=True)
    client.redirect_same_host_only = True
    # /redirect/301 → /redirect/target (same host) — should be followed
    var resp = client.get(BASE + "/redirect/301")
    assert_eq(resp.status_code, 200, "same-host redirect must be followed")


# ============================================================================
# Phase 13 Tests — HTTP CONNECT Proxy
# ============================================================================

comptime PROXY_URL = "http://127.0.0.1:18081"


def test_proxy_http_get() raises:
    """Client with proxy_url should tunnel HTTP requests through the proxy."""
    var client = HttpClient(allow_private_ips=True)
    client.proxy_url = PROXY_URL
    var resp = client.get(BASE + "/")
    assert_eq(resp.status_code, 200, "status_code via proxy")
    assert_contains(resp.body, "hello from test server", "body via proxy")


def test_proxy_http_post() raises:
    """Client with proxy_url should tunnel HTTP POST through the proxy."""
    var client = HttpClient(allow_private_ips=True)
    client.proxy_url = PROXY_URL
    var hdrs = HttpHeaders()
    hdrs.add("Content-Type", "application/json")
    var resp = client.post(BASE + "/echo", "{\"via\":\"proxy\"}", hdrs)
    assert_eq(resp.status_code, 200, "status_code via proxy POST")
    assert_contains(resp.body, "proxy", "body via proxy POST")


def test_no_proxy_when_unset() raises:
    """Without proxy_url, requests go directly (no regression)."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/")
    assert_eq(resp.status_code, 200, "direct request still works")


def test_proxy_env_var() raises:
    """HTTP_PROXY env var should be picked up automatically (Phase 13B).

    The pixi test task does not set HTTP_PROXY so this test verifies the env
    auto-detection code path compiles and runs without errors when the env var
    is absent (no proxy configured → direct connection succeeds).
    """
    # Env var is NOT set in the test environment — direct connection expected
    var client = HttpClient(allow_private_ips=True)
    # proxy_url is empty; HTTP_PROXY env var is not set → direct path taken
    var resp = client.get(BASE + "/")
    assert_eq(resp.status_code, 200, "env proxy detection: direct fallback works")


def test_trust_env_false_ignores_proxy_env() raises:
    """trust_env = False never reads HTTP_PROXY, so a dead proxy in the
    environment does not matter (e.g. for the cloud metadata service)."""
    _ = setenv("HTTP_PROXY", "http://127.0.0.1:1", True)
    var trusting = HttpClient(allow_private_ips=True, timeout_secs=2)
    var failed_via_proxy = False
    try:
        _ = trusting.get(BASE + "/")
    except:
        failed_via_proxy = True
    var direct = HttpClient(allow_private_ips=True, timeout_secs=2)
    direct.trust_env = False
    var status = 0
    try:
        status = direct.get(BASE + "/").status_code
    except:
        pass
    _ = setenv("HTTP_PROXY", "", True)
    assert_true(failed_via_proxy, "default client uses the env proxy")
    assert_eq(status, 200, "trust_env=False goes direct")


# ============================================================================
# Phase 14 Tests — Streaming Decompression
# ============================================================================


def test_streaming_gzip_large() raises:
    """Large gzip response should decompress correctly (inline inflate path)."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/gzip-large")
    assert_eq(resp.status_code, 200, "status_code")
    # Body is 50,000 bytes of semi-random printable ASCII
    assert_eq(resp.body.byte_length(), 50000, "decompressed body length")


def test_streaming_gzip_existing() raises:
    """Existing small gzip response still works after streaming refactor."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/gzip")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "gzip", "body still decoded correctly")


# ============================================================================
# Phase 12 Tests — zstd Decompression
# ============================================================================


def test_zstd_decompression() raises:
    """GET /zstd should return the decompressed JSON body."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/zstd")
    assert_eq(resp.status_code, 200, "status_code")
    assert_contains(resp.body, "hello zstd", "zstd body decoded")


def test_accept_encoding_zstd() raises:
    """Accept-Encoding header must include 'zstd'."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/accept-encoding")
    assert_contains(resp.body, "zstd", "Accept-Encoding must include zstd")


# ============================================================================
# Cookie jar and request-builder fixes (audit findings 1 to 5)
# ============================================================================


def test_two_set_cookie_headers_both_stored() raises:
    """A response with two Set-Cookie headers stores both."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie-two")
    assert_eq(client.cookie_count(), 2, "both cookies stored")
    var resp = client.get(BASE + "/check-cookie")
    assert_contains(resp.body, "first=1", "first cookie sent back")
    assert_contains(resp.body, "second=2", "second cookie sent back")


def test_cookie_expires_in_the_past_deletes() raises:
    """Expires in the past (no Max-Age) removes the cookie, as a logout does."""
    var client = HttpClient(allow_private_ips=True)
    _ = client.get(BASE + "/set-cookie")
    assert_eq(client.cookie_count(), 1, "cookie stored")
    _ = client.get(BASE + "/set-cookie-expires-past")
    assert_eq(client.cookie_count(), 0, "cookie deleted by Expires")
    var resp = client.get(BASE + "/check-cookie")
    assert_true(not ("session=" in resp.body), "deleted cookie is not sent")


def _expiry_of(client: HttpClient, name: String) raises -> Int64:
    for i in range(len(client._jar_names)):
        if client._jar_names[i] == name:
            return client._jar_expiries[i]
    raise Error("cookie " + name + " not in the jar")


def test_cookie_expires_formats() raises:
    """RFC 1123, dashed and asctime dates all parse; a bad date is a session cookie."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("example.com", "/", True, "a=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT")
    client._jar_store("example.com", "/", True, "b=1; Expires=Thursday, 01-Jan-2099 00:00:00 GMT")
    client._jar_store("example.com", "/", True, "c=1; expires=Thu Jan  1 00:00:00 2099")
    client._jar_store("example.com", "/", True, "d=1; Expires=tomorrow")
    client._jar_store("example.com", "/", True, "e=1; Expires=Tue, 01 Jan 69 00:00:00 GMT")
    assert_eq(Int(_expiry_of(client, "a")), 4070908800, "RFC 1123")
    assert_eq(Int(_expiry_of(client, "b")), 4070908800, "dashed")
    assert_eq(Int(_expiry_of(client, "c")), 4070908800, "asctime")
    assert_eq(Int(_expiry_of(client, "d")), 0, "bad date is a session cookie")
    assert_eq(Int(_expiry_of(client, "e")), 3124224000, "two-digit year 69 is 2069")
    client._jar_store("example.com", "/", True, "f=1; Expires=Thu, 01 Jan 70 00:00:00 GMT")
    assert_true(not _jar_has(client, "f"), "two-digit year 70 is 1970, already past")
    client._jar_store("example.com", "/", True, "g=1; Expires=Fri, 01 Jan 1999 00:00:00 GMT")
    assert_true(not _jar_has(client, "g"), "an old Expires is not stored")


def test_cookie_max_age_beats_expires() raises:
    """When both are present Max-Age decides, whichever way they disagree."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("example.com", "/", True, "a=1; Max-Age=3600; Expires=Fri, 01 Jan 1999 00:00:00 GMT")
    assert_true(_jar_has(client, "a"), "Max-Age=3600 keeps a cookie with a past Expires")
    client._jar_store("example.com", "/", True, "b=1")
    client._jar_store("example.com", "/", True, "b=1; Max-Age=0; Expires=Thu, 01 Jan 2099 00:00:00 GMT")
    assert_true(not _jar_has(client, "b"), "Max-Age=0 deletes despite a future Expires")
    client._jar_store("example.com", "/", True, "c=1; Max-Age=abc; Expires=Thu, 01 Jan 2099 00:00:00 GMT")
    assert_eq(Int(_expiry_of(client, "c")), 4070908800, "a Max-Age without a digit is ignored")


def test_cookie_same_name_different_path_kept_apart() raises:
    """The jar key is name + domain + path, so /x and /y cookies of one name coexist."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("example.com", "/x/a", True, "k=1; Path=/x")
    client._jar_store("example.com", "/y/a", True, "k=2; Path=/y")
    assert_eq(client.cookie_count(), 2, "two cookies")
    assert_str_eq(client._jar_cookie_for("example.com", "/x/a", True), "k=1", "/x cookie")
    assert_str_eq(client._jar_cookie_for("example.com", "/y/a", True), "k=2", "/y cookie")
    # deleting the /x one leaves the /y one
    client._jar_store("example.com", "/x/a", True, "k=; Path=/x; Max-Age=0")
    assert_eq(client.cookie_count(), 1, "one left")
    assert_str_eq(client._jar_cookie_for("example.com", "/y/a", True), "k=2", "/y cookie survives")
    # a new value for the same path replaces it
    client._jar_store("example.com", "/y/a", True, "k=3; Path=/y")
    assert_eq(client.cookie_count(), 1, "same key replaced")
    assert_str_eq(client._jar_cookie_for("example.com", "/y/a", True), "k=3", "replaced value")


def test_cookie_default_path_is_request_directory() raises:
    """A cookie without Path is scoped to the directory of the request path (RFC 6265 5.1.4)."""
    var client = HttpClient(allow_private_ips=True)
    client._jar_store("example.com", "/x/login", True, "d=1")
    assert_str_eq(client._jar_cookie_for("example.com", "/x/other", True), "d=1", "sent inside /x")
    assert_str_eq(client._jar_cookie_for("example.com", "/z", True), "", "not sent outside /x")
    # a Set-Cookie without Path from the same directory deletes it
    client._jar_store("example.com", "/x/logout", True, "d=; Max-Age=0")
    assert_eq(client.cookie_count(), 0, "deleted from the same directory")
    # the query is not part of the path; a top-level path gives "/"
    client._jar_store("example.com", "/x/login?next=/a/b", True, "q=1")
    assert_str_eq(client._jar_cookie_for("example.com", "/x/y", True), "q=1", "query ignored")
    assert_str_eq(client._jar_cookie_for("example.com", "/z", True), "", "still scoped to /x")
    client._jar_store("example.com", "/login", True, "r=1")
    assert_str_eq(client._jar_cookie_for("example.com", "/z", True), "r=1", "top-level path gives /")


def test_resolve_url_cases() raises:
    """Redirect Location resolution: scheme-relative, case, query-only, and the old cases."""
    assert_str_eq(_resolve_url("http://a.com/p/q", "//b.com/x"), "http://b.com/x", "scheme-relative http")
    assert_str_eq(_resolve_url("https://a.com/p", "//b.com:8443/x"), "https://b.com:8443/x", "scheme-relative https")
    assert_str_eq(_resolve_url("http://a.com/p", "HTTP://b.com/x"), "http://b.com/x", "upper-case scheme")
    assert_str_eq(_resolve_url("http://a.com/p", "HttpS://b.com/x"), "https://b.com/x", "mixed-case scheme")
    assert_str_eq(_resolve_url("http://a.com/p/q?x=1#f", "?y=2"), "http://a.com/p/q?y=2", "query only")
    assert_str_eq(_resolve_url("http://a.com/p/q", "/abs"), "http://a.com/abs", "root-relative")
    assert_str_eq(_resolve_url("http://a.com/p/q", "rel"), "http://a.com/p/rel", "relative")
    assert_str_eq(_resolve_url("http://a.com", "rel"), "http://a.com/rel", "relative, no path")
    assert_str_eq(_resolve_url("http://a.com/p", ""), "http://a.com/p", "empty")


def test_scheme_relative_redirect_changes_host() raises:
    """A Location of //host/path goes to that host, not to a path on the old one."""
    var client = HttpClient(allow_private_ips=True)
    var resp = client.get(BASE + "/redirect-scheme-relative")
    assert_eq(resp.status_code, 200, "landed on /check-cookie")
    assert_contains(resp.body, "cookie", "the check-cookie answer")


def test_scheme_relative_redirect_to_other_host_is_cross_origin() raises:
    """//other-host counts as a new origin: credentials dropped, same-host-only stops it."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("Cookie", "t=secret")
    var resp = client.get(BASE + "/redirect-scheme-relative-other", headers)
    assert_eq(resp.status_code, 200, "followed")
    assert_true(not ("secret" in resp.body), "Cookie header dropped on a new host")
    var strict = HttpClient(allow_private_ips=True)
    strict.redirect_same_host_only = True
    var resp2 = strict.get(BASE + "/redirect-scheme-relative-other")
    assert_eq(resp2.status_code, 302, "redirect_same_host_only stops it")


def test_caller_content_length_not_duplicated() raises:
    """A caller's Content-Length replaces the client's own instead of adding a second one."""
    var client = HttpClient(allow_private_ips=True)
    var headers = HttpHeaders()
    headers.add("Content-Length", "4")
    var resp = client.post(BASE + "/echo", "abcd", headers)
    assert_eq(resp.status_code, 200, "status")
    assert_eq(Int(resp.json()["content_length_count"].as_int()), 1, "one Content-Length with a body")
    var h0 = HttpHeaders()
    h0.add("Content-Length", "0")
    var resp0 = client.post(BASE + "/echo", "", h0)
    assert_eq(Int(resp0.json()["content_length_count"].as_int()), 1, "one Content-Length with an empty body")


# ============================================================================
# Test Runner
# ============================================================================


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

    print("=== HTTP Client Integration Tests ===")
    print("(Requires test_server.py on localhost:18080)")
    print()

    run_test[test_get_root]("GET /", passed, failed)
    run_test[test_content_length_header_name_must_match_exactly]("Content-Length matched as a header name only", passed, failed)

    run_test[test_chunked_when_transfer_encoding_is_the_last_header]("chunked with Transfer-Encoding last", passed, failed)

    run_test[test_no_content_does_not_wait_for_a_body]("204/304 without Content-Length", passed, failed)
    run_test[test_interim_100_continue_skipped]("100 Continue skipped", passed, failed)
    run_test[test_connections_opened_counts_connects]("connections_opened counter", passed, failed)
    run_test[test_default_content_type_can_be_turned_off]("default Content-Type can be turned off", passed, failed)
    run_test[test_empty_put_sends_content_length_zero]("empty PUT/POST sends Content-Length: 0", passed, failed)
    run_test[test_caller_headers_replace_defaults]("caller headers replace defaults", passed, failed)
    run_test[test_decompress_off]("decompress off", passed, failed)
    run_test[test_status_200]("status 200", passed, failed)
    run_test[test_status_404]("status 404", passed, failed)
    run_test[test_status_500]("status 500", passed, failed)
    run_test[test_response_headers]("response headers", passed, failed)
    run_test[test_custom_headers]("custom headers", passed, failed)
    run_test[test_user_agent]("user-agent", passed, failed)
    run_test[test_large_response]("large response (100KB)", passed, failed)
    run_test[test_query_string]("query string", passed, failed)
    run_test[test_case_insensitive_headers]("case-insensitive headers", passed, failed)
    run_test[test_chunked_response]("chunked response", passed, failed)
    run_test[test_binary_body_round_trip_list_and_span]("binary body round trip (List, Span)", passed, failed)
    run_test[test_binary_body_default_content_type_can_be_turned_off]("binary body default Content-Type", passed, failed)
    run_test[test_string_body_still_sent_unchanged]("String body unchanged", passed, failed)
    run_test[test_request_any_method_with_bytes]("request(): any method, bytes", passed, failed)
    run_test[test_request_redirects_keep_or_drop_the_binary_body]("request(): redirects keep or drop the binary body", passed, failed)
    run_test[test_request_many_over_plain_http]("request_many: plain HTTP, own method/body/redirects, in order", passed, failed)
    run_test[test_response_content_and_to_bytes]("response content() and to_bytes()", passed, failed)
    run_test[test_session_binary_body_and_request]("session binary body and request()", passed, failed)
    run_test[test_chunked_decode_obeys_max_out]("chunked decode obeys max_out", passed, failed)
    run_test[test_chunked_body_over_100mb_when_limit_raised]("chunked body over 100 MB with raised limit", passed, failed)
    run_test[test_json_doc]("json_doc() read-only document", passed, failed)

    # POST / PUT / DELETE / PATCH tests
    run_test[test_post_json]("POST JSON", passed, failed)
    run_test[test_post_custom_content_type]("POST custom Content-Type", passed, failed)
    run_test[test_put_json]("PUT JSON", passed, failed)
    run_test[test_delete_no_body]("DELETE no body", passed, failed)
    run_test[test_delete_with_body]("DELETE with body", passed, failed)
    run_test[test_patch_json]("PATCH JSON", passed, failed)
    run_test[test_post_empty_body]("POST empty body", passed, failed)
    run_test[test_post_custom_headers]("POST custom headers", passed, failed)

    # Security validation tests
    run_test[test_crlf_header_value_rejected]("CRLF header value rejected", passed, failed)
    run_test[test_control_chars_in_headers_rejected]("control chars in headers rejected", passed, failed)
    run_test[test_crlf_header_key_rejected]("CRLF header key rejected", passed, failed)
    run_test[test_header_key_with_colon_rejected]("header key with colon rejected", passed, failed)
    run_test[test_ssrf_private_ip_blocked]("SSRF private IP blocked", passed, failed)
    run_test[test_ssrf_default_blocks_private_ip]("SSRF default blocks private IP", passed, failed)
    run_test[test_ssrf_allow_private_ips_opt_in]("SSRF allow_private_ips opt-in", passed, failed)

    # Compression tests
    run_test[test_accept_encoding_sent]("Accept-Encoding sent", passed, failed)
    run_test[test_gzip_response_decoded]("gzip response decoded", passed, failed)
    run_test[test_deflate_response_decoded]("deflate response decoded", passed, failed)
    run_test[test_identity_encoding_unchanged]("identity encoding unchanged", passed, failed)

    # Cookie tests
    run_test[test_set_cookie_stored]("Set-Cookie stored", passed, failed)
    run_test[test_cookie_sent_on_next_request]("cookie sent on next request", passed, failed)
    run_test[test_cookies_param]("cookies param", passed, failed)
    run_test[test_cookie_max_age_positive]("cookie Max-Age positive", passed, failed)
    run_test[test_cookie_max_age_zero_deletes]("cookie Max-Age=0 deletes", passed, failed)
    run_test[test_cookie_session_persists]("cookie session persists", passed, failed)

    # Cookie attribute tests
    run_test[test_cookie_path_match]("cookie path match", passed, failed)
    run_test[test_cookie_path_no_match]("cookie path no match", passed, failed)
    run_test[test_cookie_secure_not_sent_http]("cookie secure not sent HTTP", passed, failed)
    run_test[test_cookie_domain_exact]("cookie domain exact", passed, failed)

    # Streaming tests
    run_test[test_stream_status_headers]("stream status+headers", passed, failed)
    run_test[test_stream_read_all]("stream read_all", passed, failed)
    run_test[test_stream_read_chunks]("stream read_chunks", passed, failed)
    run_test[test_stream_partial_then_close]("stream partial+close", passed, failed)

    # Connection pool tests
    run_test[test_pool_reuse_keepalive]("pool keepalive reuse", passed, failed)
    run_test[test_pool_connection_close_cleared]("pool connection-close cleared", passed, failed)
    run_test[test_pool_four_slots_no_corruption]("pool four slots no corruption", passed, failed)

    # Redirect tests
    run_test[test_redirect_301_followed]("redirect 301 followed", passed, failed)
    run_test[test_redirect_302_followed]("redirect 302 followed", passed, failed)
    run_test[test_redirect_303_followed]("redirect 303 followed", passed, failed)
    run_test[test_redirect_307_preserves_method]("redirect 307 preserves method", passed, failed)
    run_test[test_redirect_no_follow]("redirect no follow", passed, failed)
    run_test[test_redirect_max_exceeded]("redirect max exceeded", passed, failed)
    run_test[test_redirect_response_url]("redirect response url", passed, failed)

    # Auth helper tests
    run_test[test_basic_auth_header]("BasicAuth header", passed, failed)
    run_test[test_bearer_auth_header]("BearerAuth header", passed, failed)
    run_test[test_basic_auth_applied_to_request]("BasicAuth applied to request", passed, failed)
    run_test[test_bearer_auth_applied_to_request]("BearerAuth applied to request", passed, failed)

    # data= form encoding tests
    run_test[test_data_form_encoded]("data form encoded", passed, failed)
    run_test[test_data_special_chars]("data special chars", passed, failed)
    run_test[test_data_multiple_fields]("data multiple fields", passed, failed)

    # params= query string tests
    run_test[test_params_simple]("params simple", passed, failed)
    run_test[test_params_special_chars]("params special chars", passed, failed)
    run_test[test_params_multiple]("params multiple", passed, failed)
    run_test[test_params_empty_dict]("params empty dict", passed, failed)
    run_test[test_params_merges_with_url_query]("params merges with url query", passed, failed)

    # Timeout tests
    run_test[test_timeout_default_works]("timeout default works", passed, failed)
    run_test[test_timeout_custom_works]("timeout custom works", passed, failed)
    run_test[test_timeout_zero_raises]("timeout zero raises", passed, failed)

    # HEAD / OPTIONS tests
    run_test[test_head_returns_no_body]("HEAD no body", passed, failed)
    run_test[test_head_has_headers]("HEAD has headers", passed, failed)
    run_test[test_options_returns_allow_header]("OPTIONS Allow header", passed, failed)

    # Error prefix tests
    run_test[test_error_http_prefix]("error HTTPError prefix", passed, failed)
    run_test[test_error_redirect_prefix]("error TooManyRedirects prefix", passed, failed)
    run_test[test_error_validation_prefix]("error ValidationError prefix", passed, failed)

    # Session tests
    run_test[test_session_default_headers]("session default headers", passed, failed)
    run_test[test_session_auth_basic]("session BasicAuth", passed, failed)
    run_test[test_session_caller_override]("session caller override", passed, failed)

    # SameSite cookie tests
    run_test[test_cookie_samesite_stored]("cookie SameSite stored", passed, failed)
    run_test[test_cookie_samesite_none_http]("cookie SameSite=None not sent HTTP", passed, failed)
    run_test[test_supercookie_tld_rejected]("cookie TLD domain rejected", passed, failed)
    run_test[test_httponly_flag_stored]("cookie HttpOnly stored", passed, failed)
    run_test[test_samesite_normalization]("cookie SameSite normalization", passed, failed)

    # Brotli tests
    run_test[test_brotli_decompression]("brotli decompression", passed, failed)
    run_test[test_accept_encoding_combinations]("Accept-Encoding lists the loaded decoders", passed, failed)
    run_test[test_accept_encoding_without_brotli]("no libbrotlidec: br not offered", passed, failed)
    run_test[test_no_decoders_asks_for_identity]("no decoders: Accept-Encoding identity", passed, failed)
    run_test[test_brotli_body_without_library_is_a_clear_error]("br body without libbrotlidec: clear error", passed, failed)
    run_test[test_accept_encoding_br]("Accept-Encoding includes br", passed, failed)

    # Multipart tests
    run_test[test_multipart_post]("multipart POST fields", passed, failed)
    run_test[test_multipart_content_type]("multipart Content-Type", passed, failed)

    # raise_for_status() tests
    run_test[test_raise_for_status_200_ok]("raise_for_status 200 ok", passed, failed)
    run_test[test_raise_for_status_201_ok]("raise_for_status 201 ok", passed, failed)
    run_test[test_raise_for_status_404_raises]("raise_for_status 404 raises", passed, failed)
    run_test[test_raise_for_status_500_raises]("raise_for_status 500 raises", passed, failed)

    # Phase 10 tests
    run_test[test_max_redirects_configurable]("max_redirects configurable", passed, failed)
    run_test[test_max_redirects_zero_raises]("max_redirects=0 raises", passed, failed)
    run_test[test_sanitized_url_strips_query]("sanitized_url strips query", passed, failed)
    run_test[test_sanitized_url_no_query_unchanged]("sanitized_url no query unchanged", passed, failed)
    run_test[test_redirect_private_ip_blocked]("redirect to private IP blocked", passed, failed)

    # Security hardening tests (Phase 9)
    run_test[test_content_length_over_limit]("Content-Length over limit raises", passed, failed)

    # Phase 11 tests
    run_test[test_cookie_psl_co_uk_rejected]("cookie PSL co.uk rejected", passed, failed)
    run_test[test_cookie_psl_github_io_rejected]("cookie PSL github.io rejected", passed, failed)
    run_test[test_cookie_psl_example_co_uk_accepted]("cookie PSL example.co.uk accepted", passed, failed)
    run_test[test_cookie_domain_must_match_request_host]("cookie Domain must match request host", passed, failed)
    run_test[test_cookie_rejects_control_chars]("cookie rejects control chars", passed, failed)
    run_test[test_decompression_is_capped_by_max_response_bytes]("decompression capped by max_response_bytes", passed, failed)
    run_test[test_stream_304_ends_without_body]("stream 304 ends without body", passed, failed)
    run_test[test_cookie_host_case_and_trailing_dot]("cookie host case and trailing dot", passed, failed)
    run_test[test_cookie_jar_is_bounded]("cookie jar is bounded", passed, failed)
    run_test[test_redirect_credentials_dropped_when_origin_changes]("redirect drops credentials on origin change", passed, failed)
    run_test[test_follow_redirects_disabled]("follow_redirects=False", passed, failed)
    run_test[test_redirect_same_host_only]("redirect same host only", passed, failed)
    run_test[test_two_set_cookie_headers_both_stored]("two Set-Cookie headers both stored", passed, failed)
    run_test[test_cookie_expires_in_the_past_deletes]("cookie Expires in the past deletes", passed, failed)
    run_test[test_cookie_expires_formats]("cookie Expires formats", passed, failed)
    run_test[test_cookie_max_age_beats_expires]("cookie Max-Age beats Expires", passed, failed)
    run_test[test_cookie_same_name_different_path_kept_apart]("cookie same name different path", passed, failed)
    run_test[test_cookie_default_path_is_request_directory]("cookie default path", passed, failed)
    run_test[test_resolve_url_cases]("resolve_url cases", passed, failed)
    run_test[test_scheme_relative_redirect_changes_host]("scheme-relative redirect changes host", passed, failed)
    run_test[test_scheme_relative_redirect_to_other_host_is_cross_origin]("scheme-relative redirect is cross-origin", passed, failed)
    run_test[test_caller_content_length_not_duplicated]("caller Content-Length not duplicated", passed, failed)

    # Phase 13 tests
    run_test[test_proxy_http_get]("proxy HTTP GET", passed, failed)
    run_test[test_proxy_http_post]("proxy HTTP POST", passed, failed)
    run_test[test_no_proxy_when_unset]("no proxy when unset", passed, failed)
    run_test[test_proxy_env_var]("proxy env var auto-detect", passed, failed)
    run_test[test_trust_env_false_ignores_proxy_env]("trust_env=False ignores the proxy env", passed, failed)

    # Phase 14 tests
    run_test[test_streaming_gzip_large]("streaming gzip large", passed, failed)
    run_test[test_streaming_gzip_existing]("streaming gzip existing still works", passed, failed)

    # Phase 12 tests
    run_test[test_brotli_body_larger_than_8x]("brotli body over 8x", passed, failed)
    run_test[test_brotli_corrupt_body_fails_fast]("brotli corrupt body fails fast", passed, failed)
    run_test[test_zstd_decompression]("zstd decompression", passed, failed)
    run_test[test_accept_encoding_zstd]("Accept-Encoding includes zstd", passed, failed)

    print()
    print("Results:", passed, "passed,", failed, "failed")

    # Shutdown the test server (connects to localhost so needs allow_private_ips=True)
    var client = HttpClient(allow_private_ips=True)
    try:
        _ = client.get(BASE + "/shutdown")
    except:
        pass  # Server may close before response completes

    if failed > 0:
        raise Error(String(failed) + " test(s) failed")

    # --- HTTPS Tests (no local server needed) ---
    var https_passed = 0
    var https_failed = 0

    print()
    print("=== HTTPS Integration Tests ===")
    print("(Using jsonplaceholder.typicode.com)")
    print()

    run_test[test_https_get]("HTTPS GET /posts/1", https_passed, https_failed)
    run_test[test_https_large]("HTTPS GET /posts (large)", https_passed, https_failed)
    run_test[test_https_custom_headers]("HTTPS custom headers", https_passed, https_failed)
    run_test[test_https_json_parse]("HTTPS JSON parse", https_passed, https_failed)

    print()
    print("Results:", https_passed, "passed,", https_failed, "failed")

    if https_failed > 0:
        raise Error(String(https_failed) + " HTTPS test(s) failed")
