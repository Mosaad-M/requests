# ============================================================================
# http_client.mojo — HTTP/1.1 Client
# ============================================================================
#
# Combines the URL parser and TCP socket layer into a high-level HTTP client.
#
# Architecture:
#   HttpClient.get/post/put/delete/patch(url) -> HttpResponse
#     1. parse_url(url) -> Url (scheme, host, port, path, query)
#     2. TcpSocket.connect(host, port)
#     3. Build HTTP/1.1 request string
#     4. Send request, receive response
#     5. Parse response (status line, headers, body)
#
# Uses Connection: keep-alive and an LRU-4 connection pool per scheme
# to reuse TCP+TLS connections across sequential requests to the same host.
#
# ============================================================================

from tcp import TcpSocket, set_socket_timeout_ms, poll_fds, POLLIN
from tls.socket import TlsSocket, load_system_ca_bundle
from h2_conn import (
    Http2Conn, H2Request, H2Response, h2_preface_and_settings_exchange,
    h2_request as h2_do_request, h2_request_many,
)
from hpack import HpackHeader
from crypto.cert import X509Cert
from crypto.base64 import base64_encode
from crypto.random import csprng_bytes
from url import Url, parse_url
from json import JsonDoc, JsonValue, parse_json
from zlib_decompress import zlib_decompress, zlib_decompress_ptr, zlib_inflate
from brotli_decompress import brotli_decompress, brotli_decompress_ptr, brotli_decode
from zstd_decompress import zstd_decompress, zstd_decompress_ptr, zstd_decode
from codecs import Codecs, missing_library
from psl import is_public_suffix
from std.ffi import external_call
from std.time import perf_counter_ns, sleep
from std.os import getenv
from std.memory.alloc import unsafe_alloc


# ============================================================================
# Time Helper
# ============================================================================


def _getenv(name: String) -> String:
    """Read an environment variable by name. Returns empty string if not set."""
    return getenv(name)


def _no_proxy_matches(host: String, no_proxy: String) -> Bool:
    """Return True if host matches the NO_PROXY env var value.

    Formats supported:
      *              — bypass proxy for all hosts
      hostname       — exact match
      .suffix.com    — suffix match (matches api.suffix.com)
      192.168.1.1    — exact IP match
    Entries are comma-separated; leading/trailing whitespace is ignored.
    """
    if no_proxy.byte_length() == 0:
        return False
    var np_bytes = no_proxy.as_bytes()
    var start = 0
    var n = len(np_bytes)
    # Iterate comma-separated entries
    for i in range(n + 1):
        if i == n or np_bytes[i] == UInt8(44):  # ',' or end
            if i > start:
                # Trim whitespace
                var lo = start
                var hi = i
                while lo < hi and np_bytes[lo] == UInt8(32):
                    lo += 1
                while hi > lo and np_bytes[hi - 1] == UInt8(32):
                    hi -= 1
                if lo < hi:
                    var entry_bytes = List[UInt8](capacity=hi - lo)
                    for j in range(lo, hi):
                        entry_bytes.append(np_bytes[j])
                    var entry = String(unsafe_from_utf8=entry_bytes)
                    if entry == "*":
                        return True
                    if entry == host:
                        return True
                    # Suffix match: ".suffix" matches "api.suffix"
                    if entry.startswith(".") and host.endswith(entry):
                        return True
            start = i + 1
    return False


def _unix_time_secs() -> Int64:
    """Current Unix time in seconds, from libc time(). Declared exactly as tls
    declares it (one signature per C function per program); not
    clock_gettime, which std declares with other types."""
    return external_call["time", Int64](Int(0))


def _hex(data: List[UInt8]) -> String:
    """Lowercase hex encoding."""
    comptime DIGITS = "0123456789abcdef"
    var d = String(DIGITS).as_bytes()
    var out = List[UInt8](capacity=2 * len(data))
    for b in data:
        out.append(d[Int(b >> 4)])
        out.append(d[Int(b & 0x0F)])
    return String(unsafe_from_utf8=out)


# ============================================================================
# Error Prefix Constants and Helpers
# ============================================================================
#
# All raise sites use these helpers so callers can distinguish error categories
# via String(e).startswith("HTTPError:") etc.
#
# Categories:
#   HTTPError        — non-2xx status (raise_for_status)
#   ConnectionError  — socket / DNS / TLS failure
#   TooManyRedirects — redirect limit exceeded
#   ValidationError  — bad input (header keys/values, method, port, host)
#   ParseError       — malformed HTTP response
#   ChunkedBodyError — chunked encoding protocol violation
#   TimeoutError     — total_timeout_secs / total_timeout_ms deadline exceeded


comptime ERR_HTTP = "HTTPError"
comptime ERR_CONNECTION = "ConnectionError"
comptime ERR_REDIRECT = "TooManyRedirects"
comptime ERR_VALIDATION = "ValidationError"
comptime ERR_PARSE = "ParseError"
comptime ERR_CHUNKED = "ChunkedBodyError"
comptime ERR_TIMEOUT = "TimeoutError"

# Default maximum bytes allowed in a response body; HttpClient.max_response_bytes
# overrides it. Prevents memory exhaustion from malicious or runaway servers.
comptime MAX_RESPONSE_BYTES = 100 * 1024 * 1024  # 100 MB

# Default maximum bytes allowed in a response header block;
# HttpClient.max_header_bytes overrides it.
comptime MAX_HEADER_BYTES = 1024 * 1024  # 1 MB

# Default cap on body bytes buffered at once by one get_many batch;
# HttpClient.max_batch_bytes overrides it. A stream that would push the batch
# past it fails and is fetched again on its own.
comptime MAX_BATCH_BYTES = 1024 * 1024 * 1024  # 1 GB


def _err_http(status: Int, text: String) -> Error:
    return Error(ERR_HTTP + ": " + String(status) + " " + text)


def _err_connection(msg: String) -> Error:
    return Error(ERR_CONNECTION + ": " + msg)


def _err_redirect(max: Int) -> Error:
    return Error(ERR_REDIRECT + ": max " + String(max))


def _err_validation(msg: String) -> Error:
    return Error(ERR_VALIDATION + ": " + msg)


def _err_parse(msg: String) -> Error:
    return Error(ERR_PARSE + ": " + msg)


def _err_chunked(msg: String) -> Error:
    return Error(ERR_CHUNKED + ": " + msg)


def _err_timeout(msg: String) -> Error:
    return Error(ERR_TIMEOUT + ": " + msg)


# ============================================================================
# Per-request receive limits and deadline
# ============================================================================


struct _Limits(Copyable, Movable):
    """Size caps and the optional total deadline for one response read.

    deadline_ns is a perf_counter_ns() instant (0 = no deadline). It is checked
    between reads; on TLS the socket timeout is also shrunk to the time left
    (milliseconds), so a stalled peer cannot outlast the deadline by more than
    the kernel's timer tick.
    """

    var max_body: Int
    var max_header: Int
    var deadline_ns: Int
    var timeout_ms: Int

    def __init__(out self, max_body: Int, max_header: Int, deadline_ns: Int, timeout_ms: Int):
        self.max_body = max_body
        self.max_header = max_header
        self.deadline_ns = deadline_ns
        self.timeout_ms = timeout_ms

    def __init__(out self, *, copy: Self):
        self.max_body = copy.max_body
        self.max_header = copy.max_header
        self.deadline_ns = copy.deadline_ns
        self.timeout_ms = copy.timeout_ms

    def __init__(out self, *, deinit move: Self):
        self.max_body = move.max_body
        self.max_header = move.max_header
        self.deadline_ns = move.deadline_ns
        self.timeout_ms = move.timeout_ms


# A socket timeout is rounded to the kernel's tick, so a read capped to the
# deadline can end a little before the instant; within this slack it counts as
# the deadline.
comptime _DEADLINE_SLACK_NS = 100_000_000


def _ms_left(deadline_ns: Int) raises -> Int:
    """Milliseconds (rounded up, >= 1: 0 would mean "no timeout") until
    deadline_ns; raises once it passed."""
    var left = deadline_ns - Int(perf_counter_ns())
    if left <= 0:
        raise _err_timeout("total timeout exceeded")
    return (left + 999_999) // 1_000_000


def _check_deadline(lim: _Limits) raises:
    if lim.deadline_ns != 0:
        _ = _ms_left(lim.deadline_ns)


def _arm_tcp(sock: TcpSocket, lim: _Limits) raises:
    """Before a plain-TCP read: enforce the deadline and cap the read timeout to it."""
    if lim.deadline_ns != 0:
        set_socket_timeout_ms(sock.fd, min(lim.timeout_ms, _ms_left(lim.deadline_ns)))


def _arm_tls(mut sock: TlsSocket, lim: _Limits) raises:
    """Before a TLS read: enforce the deadline and cap the read timeout to it."""
    if lim.deadline_ns != 0:
        sock.set_timeout_ms(min(lim.timeout_ms, _ms_left(lim.deadline_ns)))


# ============================================================================
# HttpHeaders — Key-Value Header Storage
# ============================================================================


struct HttpHeaders(Copyable, Movable, Sized):
    """HTTP headers stored as parallel lists of keys and values.

    Case-insensitive get() for header lookup (HTTP headers are case-insensitive).
    """

    var _keys: List[String]
    var _values: List[String]

    def __init__(out self):
        self._keys = List[String]()
        self._values = List[String]()

    def __init__(out self, *, copy: Self):
        self._keys = copy._keys.copy()
        self._values = copy._values.copy()

    def __init__(out self, *, deinit move: Self):
        self._keys = move._keys^
        self._values = move._values^

    def add(mut self, key: String, value: String):
        """Add a header key-value pair."""
        self._keys.append(key)
        self._values.append(value)

    def get(self, key: String) -> String:
        """Get header value by key (case-insensitive). Returns empty string if not found."""
        for i in range(len(self._keys)):
            if _eq_ignore_case(self._keys[i], key):
                return self._values[i]
        return String("")

    def get_all(self, key: String) -> List[String]:
        """Every value of a header (case-insensitive), in order. Empty list if not found."""
        var out = List[String]()
        for i in range(len(self._keys)):
            if _eq_ignore_case(self._keys[i], key):
                out.append(self._values[i])
        return out^

    def has(self, key: String) -> Bool:
        """Check if a header exists (case-insensitive)."""
        for i in range(len(self._keys)):
            if _eq_ignore_case(self._keys[i], key):
                return True
        return False

    def __len__(self) -> Int:
        return len(self._keys)


# ============================================================================
# HttpResponse — Response Container
# ============================================================================


struct HttpResponse(Copyable, Movable, Deinitable):
    """HTTP response with status, headers, and body."""

    var status_code: Int
    var status_text: String
    var headers: HttpHeaders
    var body: String
    # WARNING: url stores the full request URL including any query parameters.
    # Error messages may also include the URL. Do not pass secrets in query strings
    # — use request headers or a POST body instead.
    var url: String
    var ok: Bool  # True if status_code is 200-299
    var history: List[HttpResponse]  # intermediate redirect responses (empty if no redirects)

    def __init__(out self):
        self.status_code = 0
        self.status_text = String("")
        self.headers = HttpHeaders()
        self.body = String("")
        self.url = String("")
        self.ok = False
        self.history = List[HttpResponse]()

    def __init__(out self, *, copy: Self):
        self.status_code = copy.status_code
        self.status_text = copy.status_text
        self.headers = copy.headers.copy()
        self.body = copy.body
        self.url = copy.url
        self.ok = copy.ok
        self.history = copy.history.copy()

    def __init__(out self, *, deinit move: Self):
        self.status_code = move.status_code
        self.status_text = move.status_text^
        self.headers = move.headers^
        self.body = move.body^
        self.url = move.url^
        self.ok = move.ok
        self.history = move.history^

    def __deinit__(deinit self):
        pass

    def raise_for_status(self) raises:
        """Raise an error if the response status code is 4xx or 5xx.

        Raises:
            Error with message "HTTP <code> <reason>" if status_code >= 400.
        """
        if self.status_code >= 400:
            raise _err_http(self.status_code, self.status_text)

    def sanitized_url(self) -> String:
        """Return the response URL with the query string removed.

        Use this instead of `.url` when logging errors, to avoid accidentally
        leaking secrets embedded in query parameters (e.g. API keys).

        Example:
            http://api.example.com/data?api_key=SECRET  →  http://api.example.com/data
        """
        var u = self.url
        var u_bytes = u.as_bytes()
        for i in range(len(u_bytes)):
            if u_bytes[i] == UInt8(63):  # '?'
                var trimmed = List[UInt8](capacity=i)
                for j in range(i):
                    trimmed.append(u_bytes[j])
                return String(unsafe_from_utf8=trimmed)
        return u

    def error_without_url(self) raises:
        """Like raise_for_status() but omits the URL from the error message.

        Use when the request URL contains secrets in query parameters.

        Raises:
            Error with message "HTTP <code> <reason>" if status_code >= 400.
        """
        if self.status_code >= 400:
            raise _err_http(self.status_code, self.status_text)

    def content(self) -> Span[Byte, origin_of(self)]:
        """The body as bytes: a view of `body`, no copy. Valid while the
        response lives. Use this for binary payloads; `body` holds the same
        bytes as a String."""
        return rebind[Span[Byte, origin_of(self)]](self.body.as_bytes())

    def to_bytes(self) -> List[UInt8]:
        """The body as an owned List[UInt8] (one copy)."""
        var out = List[UInt8](capacity=self.body.byte_length())
        out.extend(self.body.as_bytes())
        return out^

    def json(self) raises -> JsonValue:
        """Parse response body as JSON.

        Returns:
            Mutable JsonValue tree parsed from body.

        Raises:
            Error if body is not valid JSON.
        """
        return parse_json(self.body).to_value()

    def json_doc(self) raises -> JsonDoc:
        """Parse response body as a read-only JsonDoc (json >= 3.0).

        Faster and far more compact than json() for reading: lookups
        return views into the document instead of copies.

        Raises:
            Error if body is not valid JSON.
        """
        return parse_json(self.body)


# ============================================================================
# Auth Helpers
# ============================================================================


struct BasicAuth(Copyable, Movable):
    """HTTP Basic Authentication (RFC 7617).

    Encodes credentials as Base64(username:password) and adds the
    Authorization: Basic <credentials> header to requests.
    """

    var username: String
    var password: String

    def __init__(out self, username: String, password: String):
        self.username = username
        self.password = password

    def __init__(out self, *, copy: Self):
        self.username = copy.username
        self.password = copy.password

    def __init__(out self, *, deinit move: Self):
        self.username = move.username^
        self.password = move.password^

    def header(self) -> String:
        """Return the Authorization header value: 'Basic <base64(user:pass)>'."""
        var credentials = self.username + ":" + self.password
        var span = credentials.as_bytes()
        var cred_bytes = List[UInt8](capacity=len(span))
        for i in range(len(span)):
            cred_bytes.append(span[i])
        var encoded = base64_encode(cred_bytes)
        return "Basic " + encoded


struct BearerAuth(Copyable, Movable):
    """HTTP Bearer Token Authentication (RFC 6750).

    Adds the Authorization: Bearer <token> header to requests.
    """

    var token: String

    def __init__(out self, token: String):
        self.token = token

    def __init__(out self, *, copy: Self):
        self.token = copy.token

    def __init__(out self, *, deinit move: Self):
        self.token = move.token^

    def header(self) -> String:
        """Return the Authorization header value: 'Bearer <token>'."""
        return "Bearer " + self.token


# ============================================================================
# HttpClient — High-Level HTTP Client
# ============================================================================


struct Request(Copyable, Movable):
    """One request for request_many: method, URL, headers and an optional body."""

    var method: String
    var url: String
    var headers: HttpHeaders
    var body: List[UInt8]

    def __init__(
        out self,
        method: String,
        url: String,
        headers: HttpHeaders = HttpHeaders(),
        body: List[UInt8] = List[UInt8](),
    ):
        self.method = method
        self.url = url
        self.headers = headers.copy()
        self.body = body.copy()

    def __init__(out self, method: String, url: String, headers: HttpHeaders, body: String):
        self.method = method
        self.url = url
        self.headers = headers.copy()
        self.body = List[UInt8]()
        self.body.extend(body.as_bytes())


struct HttpClient(Movable):
    """HTTP client for making HTTP requests (GET, POST, PUT, DELETE, PATCH).

    Caches the CA bundle after the first HTTPS request and maintains an
    LRU-4 connection pool per scheme to reuse keep-alive connections.

    Usage:
        var client = HttpClient()
        var response = client.get("http://httpbin.org/get")
        print(response.status_code)
        print(response.body)
    """

    var user_agent: String
    var allow_private_ips: Bool
    var max_redirects: Int              # maximum redirects to follow (default 10)
    var follow_redirects: Bool          # if False, return first redirect response as-is
    var redirect_same_host_only: Bool   # if True, stop following cross-host redirects
    var pool_idle_timeout_secs: Int     # evict pool connections idle longer than this (default 300)
    var proxy_url: String               # HTTP proxy URL, e.g. "http://host:port" (empty = no proxy)
    var trust_env: Bool                 # read HTTP(S)_PROXY / NO_PROXY from the environment (default True)
    var total_timeout_secs: Int         # deadline for a whole request incl. redirects and retries (0 = none)
    var total_timeout_ms: Int           # same in milliseconds; > 0 wins over total_timeout_secs
    var max_retries: Int                # extra attempts after a retryable failure (0 = never retry)
    var retry_backoff_ms: Int           # base delay; doubles per attempt, jittered, capped at 30 s
    var retry_non_idempotent: Bool      # also retry POST/PATCH (may repeat side effects)
    var max_response_bytes: Int         # largest response body accepted (HTTP/1.1 and HTTP/2)
    var max_header_bytes: Int           # largest response header block accepted
    var max_batch_bytes: Int            # most body bytes held at once by one get_many batch
    var max_connections_per_host: Int   # request_many: HTTP/1.1 connections to one host (1 = one request at a time)
    var _h1_idle: List[_H1Conn]         # idle connections of finished request_many batches beyond the four pool slots
    var connections_opened: Int         # TCP connections this client has opened (pool reuse = fewer)
    var default_content_type: String    # Content-Type for a body sent without one ("" = send none)
    var decompress: Bool                # send Accept-Encoding and decode bodies (default True)
    var _timeout_ms: Int                # socket send/recv timeout (milliseconds)
    var _deadline_ns: Int               # active deadline (perf_counter_ns instant; 0 = none)
    var _deadline_depth: Int            # nesting of calls sharing the active deadline

    # CA bundle cache — loaded once on first HTTPS request
    var _ca_bundle: List[X509Cert]
    var _ca_loaded: Bool

    # Decompression libraries — dlopen'ed once, on the first request
    var _codecs: Codecs
    var _codecs_loaded: Bool

    # HTTP connection pool — LRU-4
    # Metadata in List[String]/List[Int64] (CollectionElement); sockets as flat fields
    # _http_times[i] == 0 means slot unused; >0 == last-used Unix timestamp
    var _http_keys: List[String]
    var _http_times: List[Int64]
    var _http_sock0: TcpSocket
    var _http_sock1: TcpSocket
    var _http_sock2: TcpSocket
    var _http_sock3: TcpSocket

    # HTTPS connection pool — LRU-4 (same pattern)
    var _tls_keys: List[String]
    var _tls_times: List[Int64]
    var _tls_sock0: TlsSocket
    var _tls_sock1: TlsSocket
    var _tls_sock2: TlsSocket
    var _tls_sock3: TlsSocket

    # HTTP/2 connection pool — LRU-4 (for HTTPS hosts that negotiate h2 via ALPN)
    # _h2_times[i] == 0 means slot unused; >0 == last-used Unix timestamp
    var _h2_keys:  List[String]
    var _h2_times: List[Int64]
    var _h2_conn0: Http2Conn
    var _h2_conn1: Http2Conn
    var _h2_conn2: Http2Conn
    var _h2_conn3: Http2Conn

    # Cookie jar: parallel lists (RFC 6265 attributes per entry)
    # expiry == 0 means session cookie (no expiry); >0 means Unix timestamp
    # path defaults to "/" if not set; secure=True → HTTPS only; host_only=True → exact host match
    var _jar_domains: List[String]
    var _jar_names: List[String]
    var _jar_values: List[String]
    var _jar_expiries: List[Int64]
    var _jar_paths: List[String]
    var _jar_secure: List[Bool]
    var _jar_host_only: List[Bool]
    var _jar_samesite: List[String]
    var _jar_httponly: List[Bool]

    def __init__(
        out self,
        allow_private_ips: Bool = False,
        timeout_secs: Int = 30,
        timeout_ms: Int = 0,
    ) raises:
        if timeout_ms < 0:
            raise _err_validation("timeout_ms must be >= 0, got " + String(timeout_ms))
        if timeout_ms == 0 and timeout_secs <= 0:
            raise _err_validation("timeout_secs must be > 0, got " + String(timeout_secs))
        self.user_agent = String("MojoHTTP/0.1")
        self.allow_private_ips = allow_private_ips
        self.max_redirects = 10
        self.follow_redirects = True
        self.redirect_same_host_only = False
        self.pool_idle_timeout_secs = 300
        self.proxy_url = String("")
        self.trust_env = True
        self.total_timeout_secs = 0
        self.total_timeout_ms = 0
        self.max_retries = 0
        self.retry_backoff_ms = 200
        self.retry_non_idempotent = False
        self.max_response_bytes = MAX_RESPONSE_BYTES
        self.max_header_bytes = MAX_HEADER_BYTES
        self.max_batch_bytes = MAX_BATCH_BYTES
        self.max_connections_per_host = 1
        self._h1_idle = List[_H1Conn]()
        self.connections_opened = 0
        self.default_content_type = String("application/json")
        self.decompress = True
        self._timeout_ms = timeout_ms if timeout_ms > 0 else min(timeout_secs, 1_000_000_000) * 1000
        self._deadline_ns = 0
        self._deadline_depth = 0
        self._ca_bundle = List[X509Cert]()
        self._ca_loaded = False
        self._codecs = Codecs(zlib=False, brotli=False, zstd=False)
        self._codecs_loaded = False
        # HTTP pool — 4 slots, all unused
        self._http_keys = List[String]()
        self._http_times = List[Int64]()
        for _ in range(4):
            self._http_keys.append(String(""))
            self._http_times.append(Int64(0))
        self._http_sock0 = TcpSocket()
        self._http_sock1 = TcpSocket()
        self._http_sock2 = TcpSocket()
        self._http_sock3 = TcpSocket()
        # TLS pool — 4 slots, all unused
        self._tls_keys = List[String]()
        self._tls_times = List[Int64]()
        for _ in range(4):
            self._tls_keys.append(String(""))
            self._tls_times.append(Int64(0))
        self._tls_sock0 = TlsSocket(0)
        self._tls_sock1 = TlsSocket(0)
        self._tls_sock2 = TlsSocket(0)
        self._tls_sock3 = TlsSocket(0)
        # H2 pool — 4 slots, all unused
        self._h2_keys  = List[String]()
        self._h2_times = List[Int64]()
        for _ in range(4):
            self._h2_keys.append(String(""))
            self._h2_times.append(Int64(0))
        self._h2_conn0 = Http2Conn()
        self._h2_conn1 = Http2Conn()
        self._h2_conn2 = Http2Conn()
        self._h2_conn3 = Http2Conn()
        self._jar_domains = List[String]()
        self._jar_names = List[String]()
        self._jar_values = List[String]()
        self._jar_expiries = List[Int64]()
        self._jar_paths = List[String]()
        self._jar_secure = List[Bool]()
        self._jar_host_only = List[Bool]()
        self._jar_samesite = List[String]()
        self._jar_httponly = List[Bool]()

    def __init__(out self, *, deinit move: Self):
        self.user_agent = move.user_agent^
        self.allow_private_ips = move.allow_private_ips
        self.max_redirects = move.max_redirects
        self.follow_redirects = move.follow_redirects
        self.redirect_same_host_only = move.redirect_same_host_only
        self.pool_idle_timeout_secs = move.pool_idle_timeout_secs
        self.proxy_url = move.proxy_url^
        self.trust_env = move.trust_env
        self.total_timeout_secs = move.total_timeout_secs
        self.total_timeout_ms = move.total_timeout_ms
        self.max_retries = move.max_retries
        self.retry_backoff_ms = move.retry_backoff_ms
        self.retry_non_idempotent = move.retry_non_idempotent
        self.max_response_bytes = move.max_response_bytes
        self.max_header_bytes = move.max_header_bytes
        self.max_batch_bytes = move.max_batch_bytes
        self.max_connections_per_host = move.max_connections_per_host
        self._h1_idle = move._h1_idle^
        self.connections_opened = move.connections_opened
        self.default_content_type = move.default_content_type^
        self.decompress = move.decompress
        self._timeout_ms = move._timeout_ms
        self._deadline_ns = move._deadline_ns
        self._deadline_depth = move._deadline_depth
        self._ca_bundle = move._ca_bundle^
        self._ca_loaded = move._ca_loaded
        self._codecs = move._codecs^
        self._codecs_loaded = move._codecs_loaded
        self._http_keys = move._http_keys^
        self._http_times = move._http_times^
        self._http_sock0 = move._http_sock0^
        self._http_sock1 = move._http_sock1^
        self._http_sock2 = move._http_sock2^
        self._http_sock3 = move._http_sock3^
        self._tls_keys = move._tls_keys^
        self._tls_times = move._tls_times^
        self._tls_sock0 = move._tls_sock0^
        self._tls_sock1 = move._tls_sock1^
        self._tls_sock2 = move._tls_sock2^
        self._tls_sock3 = move._tls_sock3^
        self._h2_keys  = move._h2_keys^
        self._h2_times = move._h2_times^
        self._h2_conn0 = move._h2_conn0^
        self._h2_conn1 = move._h2_conn1^
        self._h2_conn2 = move._h2_conn2^
        self._h2_conn3 = move._h2_conn3^
        self._jar_domains = move._jar_domains^
        self._jar_names = move._jar_names^
        self._jar_values = move._jar_values^
        self._jar_expiries = move._jar_expiries^
        self._jar_paths = move._jar_paths^
        self._jar_secure = move._jar_secure^
        self._jar_host_only = move._jar_host_only^
        self._jar_samesite = move._jar_samesite^
        self._jar_httponly = move._jar_httponly^

    # === GET ===

    def get(mut self, url: String) raises -> HttpResponse:
        """Perform an HTTP GET request, following redirects."""
        var headers = HttpHeaders()
        return self._follow_redirects("GET", url, _no_body(), headers, True, self.max_redirects)

    def get(mut self, url: String, headers: HttpHeaders) raises -> HttpResponse:
        """Perform an HTTP GET request with custom headers."""
        return self._follow_redirects("GET", url, _no_body(), headers, True, self.max_redirects)

    def get(mut self, url: String, params: Dict[String, String]) raises -> HttpResponse:
        """Perform an HTTP GET request with URL query parameters."""
        var headers = HttpHeaders()
        return self._follow_redirects("GET", _append_params_to_url(url, params), _no_body(), headers, True, self.max_redirects)

    def get(
        mut self, url: String, headers: HttpHeaders, params: Dict[String, String]
    ) raises -> HttpResponse:
        """Perform an HTTP GET request with custom headers and URL query parameters."""
        return self._follow_redirects("GET", _append_params_to_url(url, params), _no_body(), headers, True, self.max_redirects)

    def get(mut self, url: String, auth: BasicAuth) raises -> HttpResponse:
        """Perform an HTTP GET request with Basic Authentication."""
        var headers = HttpHeaders()
        headers.add("Authorization", auth.header())
        return self._follow_redirects("GET", url, _no_body(), headers, True, self.max_redirects)

    def get(mut self, url: String, auth: BearerAuth) raises -> HttpResponse:
        """Perform an HTTP GET request with Bearer Token Authentication."""
        var headers = HttpHeaders()
        headers.add("Authorization", auth.header())
        return self._follow_redirects("GET", url, _no_body(), headers, True, self.max_redirects)

    def get(
        mut self, url: String, allow_redirects: Bool
    ) raises -> HttpResponse:
        """Perform an HTTP GET request, optionally not following redirects."""
        var headers = HttpHeaders()
        return self._follow_redirects("GET", url, _no_body(), headers, allow_redirects, self.max_redirects)

    def cookie_count(self) -> Int:
        """Return the number of cookies stored in the cookie jar."""
        return len(self._jar_names)

    # === GET MANY (HTTP/2 multiplexing) ===

    def get_many(
        mut self, urls: List[String], headers: HttpHeaders = HttpHeaders()
    ) raises -> List[HttpResponse]:
        """GET several URLs and return their responses in the same order.

        The same headers go to every URL; see request_many for what is
        multiplexed and how failures and redirects are handled."""
        var reqs = List[Request]()
        for i in range(len(urls)):
            reqs.append(Request("GET", urls[i], headers))
        return self.request_many(reqs)

    def request_many(mut self, reqs: List[Request]) raises -> List[HttpResponse]:
        """Run several requests and return their responses in the same order.

        Requests with a safe method (GET, HEAD, OPTIONS) to the same HTTPS host
        that speaks HTTP/2 share one connection and are
        in flight together (up to the server's concurrent-stream limit), so N
        requests cost about one round trip instead of N. Each has its own
        headers and body, so a batch can carry a different Range header per
        request. Everything else (PUT, DELETE, POST, PATCH, plain HTTP, HTTP/1.1-only
        hosts) is sent one by one, exactly like request(): a request that may
        change something on the server is never re-sent by the batch.

        The first request of each host goes out alone: it opens (or reuses) the
        connection and shows whether the host speaks HTTP/2; the rest follow
        as a batch. A request whose stream fails, or that answers with a
        redirect, is sent again through the normal path, so redirects, retries
        and the total timeout behave as they do there. Raises on the first
        request that still fails; responses fetched before it are discarded.
        """
        # Check everything up front: nothing is sent if any request is invalid.
        for i in range(len(reqs)):
            _validate_method(reqs[i].method)
            for j in range(len(reqs[i].headers)):
                _validate_header_key(reqs[i].headers._keys[j])
                _validate_header_value(reqs[i].headers._values[j])
        self._deadline_begin()
        try:
            var r = self._request_many(reqs)
            self._deadline_end()
            return r^
        except e:
            self._deadline_end()
            raise e^

    def _send_one(mut self, req: Request) raises -> HttpResponse:
        return self._follow_redirects(
            req.method, req.url, Span(req.body), req.headers, True, self.max_redirects
        )

    def _request_many(mut self, reqs: List[Request]) raises -> List[HttpResponse]:
        var n = len(reqs)
        var results = List[HttpResponse]()
        var have = List[Bool]()
        var keys = List[String]()  # "scheme://host:port" for batchable requests, "" for the rest
        for i in range(n):
            results.append(HttpResponse())
            have.append(False)
            var u = parse_url(reqs[i].url)
            if _is_safe_method(reqs[i].method) and (u.scheme == "https" or self.max_connections_per_host > 1):
                keys.append(u.scheme + "://" + u.host + ":" + String(u.port))
            else:
                keys.append(String(""))

        for i in range(n):
            if have[i]:
                continue
            results[i] = self._send_one(reqs[i])
            have[i] = True
            if keys[i].byte_length() == 0:
                continue
            var group = List[Int]()
            for j in range(i + 1, n):
                if not have[j] and keys[j] == keys[i]:
                    group.append(j)
            if len(group) == 0:
                continue
            var slot = -1
            if keys[i].startswith("https://"):
                var u = parse_url(reqs[i].url)
                slot = self._h2_find_slot(u.host + ":" + String(u.port))
            if slot >= 0:
                self._request_batch(slot, reqs, group, results)
            elif self.max_connections_per_host > 1 and len(group) >= 2:
                self._h1_batch(reqs, group, results)
            else:
                for k in range(len(group)):
                    results[group[k]] = self._send_one(reqs[group[k]])
            for k in range(len(group)):
                have[group[k]] = True
        return results^

    def _request_batch(
        mut self,
        slot: Int,
        reqs: List[Request],
        group: List[Int],
        mut results: List[HttpResponse],
    ) raises:
        """Send reqs[group[k]] together on H2 slot `slot` into results."""
        var h2reqs = List[H2Request]()
        var parsed = List[Url]()
        for k in range(len(group)):
            ref r = reqs[group[k]]
            var u = parse_url(r.url)
            _validate_path(u.request_path())
            h2reqs.append(
                H2Request(
                    r.method,
                    u.request_path(),
                    self._h2_build_headers(u, Span(r.body), r.headers),
                    r.body.copy(),
                )
            )
            parsed.append(u^)
        var res = List[H2Response]()
        var ok = True
        try:
            res = self._h2_many_slot(slot, h2reqs)
        except e:
            self._h2_close_slot(slot)
            if _is_fatal_reuse_error(String(e)):
                raise e^
            ok = False
        if ok:
            self._h2_touch(slot)
        for k in range(len(group)):
            var g = group[k]
            var again = not ok or res[k].error.byte_length() > 0
            if not again:
                var r = self._h2_response(parsed[k], res[k].status, res[k].headers, res[k].body)
                again = r.status_code in (301, 302, 303, 307, 308) or (
                    self.max_retries > 0 and _is_retryable_status(r.status_code)
                )
                if not again:
                    results[g] = r^
            if again:
                results[g] = self._send_one(reqs[g])

    # -------------------------------------------------------------------------
    # request_many over several HTTP/1.1 connections (max_connections_per_host > 1)
    # -------------------------------------------------------------------------

    def _h1_take_pooled(
        mut self, key: String, is_tls: Bool, limit: Int, mut conns: List[_H1Conn]
    ):
        """Move live pooled connections to `key` into `conns` (at most `limit`)."""
        var now = _unix_time_secs()
        for i in range(4):
            if len(conns) >= limit:
                break
            if is_tls:
                if self._tls_keys[i] != key or self._tls_times[i] == Int64(0):
                    continue
                if Int(now - self._tls_times[i]) > self.pool_idle_timeout_secs:
                    self._tls_close_slot(i)
                    continue
                var c = _H1Conn(True)
                if i == 0:
                    swap(c.tls, self._tls_sock0)
                elif i == 1:
                    swap(c.tls, self._tls_sock1)
                elif i == 2:
                    swap(c.tls, self._tls_sock2)
                else:
                    swap(c.tls, self._tls_sock3)
                self._tls_times[i] = Int64(0)
                self._tls_keys[i] = String("")
                c.reused = True
                conns.append(c^)
            else:
                if self._http_keys[i] != key or self._http_times[i] == Int64(0):
                    continue
                if Int(now - self._http_times[i]) > self.pool_idle_timeout_secs:
                    self._http_close_slot(i)
                    continue
                var c = _H1Conn(False)
                if i == 0:
                    swap(c.tcp, self._http_sock0)
                elif i == 1:
                    swap(c.tcp, self._http_sock1)
                elif i == 2:
                    swap(c.tcp, self._http_sock2)
                else:
                    swap(c.tcp, self._http_sock3)
                self._http_times[i] = Int64(0)
                self._http_keys[i] = String("")
                try:
                    if c.tcp.peer_closed():
                        c.close()
                        continue
                    c.tcp.set_nonblocking(True)
                except:
                    c.close()
                    continue
                c.reused = True
                conns.append(c^)
        # Then the idle connections kept beyond the four slots; expired ones are closed.
        var j = 0
        while j < len(self._h1_idle):
            if Int(now - self._h1_idle[j].idle_since) > self.pool_idle_timeout_secs:
                var old = self._h1_idle.pop(j)
                old.close()
            elif len(conns) < limit and self._h1_idle[j].key == key and self._h1_idle[j].is_tls == is_tls:
                var c = self._h1_idle.pop(j)
                c.reused = True
                conns.append(c^)
            else:
                j += 1

    def _h1_open(mut self, url: Url, is_tls: Bool) raises -> _H1Conn:
        """A new connection for a batch (HTTP/1.1 only: the host already answered
        that way). Plain connections read without blocking."""
        var c = _H1Conn(is_tls)
        if is_tls:
            if not self._ca_loaded:
                self._ca_bundle = load_system_ca_bundle()
                self._ca_loaded = True
            var alpn = List[String]()
            alpn.append("http/1.1")
            var tcp_sock = self._tcp_connect(url.host, url.port, "https")
            var t = TlsSocket(tcp_sock.detach())
            t.connect(url.host, self._ca_bundle, alpn_protocols=alpn)
            c.tls = t^
        else:
            c.tcp = self._tcp_connect(url.host, url.port)
            c.tcp.set_nonblocking(True)
        return c^

    def _h1_send(mut self, mut c: _H1Conn, req: Request, url: Url) raises -> Bool:
        """Send `req` on `c`; False when the connection refuses it."""
        var wire = self._build_request_bytes(req.method, url, Span(req.body), req.headers)
        try:
            if c.is_tls:
                _ = c.tls.send(wire)
            else:
                c.tcp.set_nonblocking(False)
                _ = c.tcp.send_bytes(wire)
                c.tcp.set_nonblocking(True)
        except:
            return False
        return True

    def _h1_read(mut self, mut c: _H1Conn, limit: Int) raises -> Int:
        """Append what has arrived on `c` (about `limit` bytes at most, so one
        fast connection cannot starve the others) to its buffer. Raises when
        the connection closed or failed."""
        var got = 0
        while got < limit:
            var chunk = List[UInt8]()
            try:
                if c.is_tls:
                    chunk = c.tls.try_recv(262144)
                else:
                    chunk = c.tcp.recv_bytes(262144)
                    if len(chunk) == 0:
                        raise _err_connection("connection closed before the response was complete")
            except e:
                if not c.is_tls and _str_contains(String(e), "recv timed out"):
                    break  # a non-blocking socket with nothing to read
                if got > 0:
                    break  # the response may be complete; the next pass meets the close again
                raise e^
            if len(chunk) == 0:
                break
            _list_append(c.buf, chunk)
            got += len(chunk)
        return got

    def _h1_fail(
        mut self,
        mut c: _H1Conn,
        replay: Bool,
        mut again: List[Bool],
        mut queue: List[Int],
        mut ndone: Int,
        mut held: Int,
    ):
        """The connection failed with a request in flight. A pooled connection
        that gave no byte may just be stale: the request is queued for another
        connection. Anything else is sent again alone through request()."""
        var k = c.req
        held -= len(c.buf)
        var stale = replay and c.reused and len(c.buf) == 0
        c.close()
        c.req = -1
        c.buf = List[UInt8]()
        if k < 0:
            return
        if stale:
            queue.append(k)
        else:
            again[k] = True
            ndone += 1

    def _h1_batch(
        mut self,
        reqs: List[Request],
        group: List[Int],
        mut results: List[HttpResponse],
    ) raises:
        """Run reqs[group[k]] (safe methods, one host) over up to
        max_connections_per_host HTTP/1.1 connections from this thread: each
        connection carries one request at a time, and all of them are read as
        bytes arrive. A request that cannot be finished here (chunked or
        close-delimited body, redirect, a status that would be retried, a failed
        connection, a stalled one, a response that would pass max_batch_bytes)
        is sent again alone through request(); size limits and the total
        deadline raise."""
        var n = len(group)
        var urls = List[Url]()
        for k in range(n):
            var u = parse_url(reqs[group[k]].url)
            _validate_path(u.request_path())
            urls.append(u^)
        var is_tls = urls[0].scheme == "https"
        var key = urls[0].host + ":" + String(urls[0].port)
        var again = List[Bool]()
        var queue = List[Int]()  # requests still to send (a request may be queued twice)
        for k in range(n):
            again.append(False)
            queue.append(k)
        var head = 0
        var ndone = 0
        var held = 0  # response bytes held: finished bodies and partial reads
        var max_conns = min(self.max_connections_per_host, n)
        var conns = List[_H1Conn]()
        self._h1_take_pooled(key, is_tls, max_conns, conns)
        var stall_ns = self._timeout_ms * 1_000_000
        try:
            while ndone < n:
                if self._deadline_ns != 0:
                    _ = _ms_left(self._deadline_ns)

                # Give idle connections work, then open more while work is left.
                var live = 0
                for ci in range(len(conns)):
                    if conns[ci].dead:
                        continue
                    if conns[ci].req < 0 and head < len(queue):
                        var k = queue[head]
                        head += 1
                        conns[ci].req = k
                        conns[ci].buf = List[UInt8]()
                        conns[ci].need = -1
                        conns[ci].skip_body = reqs[group[k]].method == "HEAD"
                        conns[ci].progress_ns = Int(perf_counter_ns())
                        if not self._h1_send(conns[ci], reqs[group[k]], urls[k]):
                            self._h1_fail(conns[ci], True, again, queue, ndone, held)
                            continue
                    live += 1
                while head < len(queue) and live < max_conns:
                    var k = queue[head]
                    var c = _H1Conn(is_tls)
                    try:
                        c = self._h1_open(urls[k], is_tls)
                    except e:
                        if live == 0:
                            raise e^
                        max_conns = live  # the server will not take more: carry on with these
                        break
                    head += 1
                    c.req = k
                    c.skip_body = reqs[group[k]].method == "HEAD"
                    c.progress_ns = Int(perf_counter_ns())
                    var sent = False
                    try:
                        sent = self._h1_send(c, reqs[group[k]], urls[k])
                    except e:
                        c.close()
                        raise e^
                    if sent:
                        live += 1
                    else:
                        self._h1_fail(c, True, again, queue, ndone, held)
                    conns.append(c^)
                if ndone >= n:
                    break

                # Which connections have something to read.
                var ready = List[Int]()
                var fds = List[Int32]()
                var events = List[Int16]()
                var idx = List[Int]()
                for ci in range(len(conns)):
                    if conns[ci].dead or conns[ci].req < 0:
                        continue
                    if conns[ci].is_tls and conns[ci].tls.pending():
                        ready.append(ci)
                    else:
                        fds.append(conns[ci].fd())
                        events.append(POLLIN)
                        idx.append(ci)
                if len(idx) > 0:
                    var wait_ms = 100
                    if len(ready) > 0:
                        wait_ms = 0
                    elif self._deadline_ns != 0:
                        wait_ms = min(wait_ms, _ms_left(self._deadline_ns))
                    var revents = poll_fds(fds, events, wait_ms)
                    for j in range(len(idx)):
                        if revents[j] != 0:
                            ready.append(idx[j])

                var now = Int(perf_counter_ns())
                for ri in range(len(ready)):
                    var ci = ready[ri]
                    var k = conns[ci].req
                    var got = 0
                    try:
                        got = self._h1_read(conns[ci], 1048576)
                    except:
                        self._h1_fail(conns[ci], True, again, queue, ndone, held)
                        continue
                    if got > 0:
                        conns[ci].progress_ns = now
                        held += got
                        if held > self.max_batch_bytes:
                            # this response would push the batch past its limit: fetch it alone
                            self._h1_fail(conns[ci], False, again, queue, ndone, held)
                            continue
                    if conns[ci].need < 0:
                        conns[ci].need = _h1_scan(
                            conns[ci].buf, conns[ci].skip_body,
                            self.max_header_bytes, self.max_response_bytes,
                        )
                        if conns[ci].need == -2:
                            self._h1_fail(conns[ci], False, again, queue, ndone, held)
                            continue
                    if conns[ci].need < 0 or len(conns[ci].buf) < conns[ci].need:
                        continue

                    # A whole response: finish it like request() does.
                    var raw = List[UInt8]()
                    swap(raw, conns[ci].buf)
                    held -= len(raw)
                    var extra = len(raw) > conns[ci].need
                    if extra:
                        raw.resize(unsafe_uninit_length=conns[ci].need)  # bytes past the response are not its body
                    var reusable = False
                    var resp = self._finish_response(raw^, urls[k], reqs[group[k]].url, reusable)
                    var close_it = extra or not reusable or _eq_ignore_case(resp.headers.get("Connection"), "close")
                    conns[ci].req = -1
                    conns[ci].need = -1
                    conns[ci].reused = False
                    ndone += 1
                    if close_it:
                        conns[ci].close()
                    if resp.status_code in (301, 302, 303, 307, 308) or (
                        self.max_retries > 0 and _is_retryable_status(resp.status_code)
                    ):
                        again[k] = True
                    else:
                        held += resp.body.byte_length()
                        results[group[k]] = resp^

                # A connection that has been silent for the socket timeout is given up.
                now = Int(perf_counter_ns())
                for ci in range(len(conns)):
                    if conns[ci].dead or conns[ci].req < 0:
                        continue
                    if stall_ns > 0 and now - conns[ci].progress_ns > stall_ns:
                        self._h1_fail(conns[ci], False, again, queue, ndone, held)
        except e:
            for ci in range(len(conns)):
                conns[ci].close()
            raise e^

        # Idle connections go back to the pool: four into its slots (where request()
        # finds them), the rest to the idle list, up to max_connections_per_host.
        var slots_used = 0
        var kept = 0
        for ci in range(len(conns)):
            if conns[ci].dead:
                continue
            if self._timeout_ms > 0:
                # a connect capped to the deadline left a short timeout on the socket
                try:
                    if is_tls:
                        conns[ci].tls.set_timeout_ms(self._timeout_ms)
                    else:
                        set_socket_timeout_ms(conns[ci].tcp.fd, self._timeout_ms)
                except:
                    pass
            if slots_used < 4:
                slots_used += 1
                if is_tls:
                    var t = TlsSocket(0)
                    swap(t, conns[ci].tls)
                    _ = self._tls_put(key, t^)
                else:
                    var t = TcpSocket()
                    swap(t, conns[ci].tcp)
                    try:
                        t.set_nonblocking(False)
                        _ = self._http_put(key, t^)
                    except:
                        pass
                conns[ci].dead = True
            elif kept + 4 < self.max_connections_per_host and len(self._h1_idle) < 64:
                kept += 1
                conns[ci].key = key
                conns[ci].idle_since = _unix_time_secs()
                conns[ci].req = -1
                var parked = _H1Conn(is_tls)
                swap(parked, conns[ci])
                self._h1_idle.append(parked^)
            else:
                conns[ci].close()
        for k in range(n):
            if again[k]:
                results[group[k]] = self._send_one(reqs[group[k]])

    def _h2_find_slot(mut self, key: String) -> Int:
        """H2 pool slot holding a live connection for host:port `key`, or -1."""
        var now = _unix_time_secs()
        for i in range(4):
            if self._h2_keys[i] == key and self._h2_times[i] > Int64(0):
                if Int(now - self._h2_times[i]) > self.pool_idle_timeout_secs:
                    self._h2_close_slot(i)
                    continue
                return i
        return -1

    def _h2_many_slot(
        mut self, slot: Int, reqs: List[H2Request]
    ) raises -> List[H2Response]:
        var mb = self.max_response_bytes
        var mh = self.max_header_bytes
        var dl = self._deadline_ns
        var ts = self._timeout_ms
        if slot == 0:
            self._h2_conn0._timeout_ms = ts
            return h2_request_many(self._h2_conn0, reqs, mb, mh, dl, self.max_batch_bytes)
        elif slot == 1:
            self._h2_conn1._timeout_ms = ts
            return h2_request_many(self._h2_conn1, reqs, mb, mh, dl, self.max_batch_bytes)
        elif slot == 2:
            self._h2_conn2._timeout_ms = ts
            return h2_request_many(self._h2_conn2, reqs, mb, mh, dl, self.max_batch_bytes)
        else:
            self._h2_conn3._timeout_ms = ts
            return h2_request_many(self._h2_conn3, reqs, mb, mh, dl, self.max_batch_bytes)

    # === STREAM ===

    def get_stream(mut self, url_str: String) raises -> StreamResponse:
        """Perform a GET and return a StreamResponse for incremental body reading.

        Always opens a fresh connection (does not reuse the keep-alive pool).
        The returned StreamResponse owns the socket. Consume with read_chunk()
        or read_all(), then call close() when done.
        """
        _validate_method("GET")
        var url = parse_url(url_str)
        _validate_path(url.request_path())

        # Build request — Connection: close so server signals EOF
        var req_buf = List[UInt8](capacity=512)
        _append_str(req_buf, "GET ")
        _append_str(req_buf, url.request_path())
        _append_str(req_buf, " HTTP/1.1\r\nHost: ")
        _append_str(req_buf, url.host_header())
        _append_str(req_buf, "\r\nUser-Agent: ")
        _append_str(req_buf, self.user_agent)
        _append_str(req_buf, "\r\nAccept: */*\r\nConnection: close\r\n\r\n")

        var is_tls = (url.scheme == "https")
        var http_sock = TcpSocket()
        var tls_sock = TlsSocket(0)
        var raw_buf = List[UInt8]()

        var header_end = -1

        self.connections_opened += 1
        if is_tls:
            if not self._ca_loaded:
                self._ca_bundle = load_system_ca_bundle()
                self._ca_loaded = True
            http_sock.connect(
                url.host, url.port,
                reject_private_ips=not self.allow_private_ips,
                timeout_ms=self._connect_timeout(),
            )
            tls_sock = TlsSocket(http_sock.detach())
            tls_sock.connect(url.host, self._ca_bundle)
            _ = tls_sock.send(req_buf)
            while header_end < 0:
                var chunk = tls_sock.recv(4096)
                if len(chunk) == 0:
                    raise _err_connection("stream: connection closed before headers")
                _list_append(raw_buf, chunk)
                header_end = _buf_find_crlf_crlf(raw_buf)
                if (header_end < 0 and len(raw_buf) > self.max_header_bytes) or header_end + 4 > self.max_header_bytes:
                    raise _err_connection("stream: response headers exceed size limit")
        else:
            http_sock.connect(
                url.host, url.port,
                reject_private_ips=not self.allow_private_ips,
                timeout_ms=self._connect_timeout(),
            )
            var request = String(unsafe_from_utf8=req_buf)
            _ = http_sock.send(request)
            while header_end < 0:
                var chunk = http_sock.recv_bytes(4096)
                if len(chunk) == 0:
                    raise _err_connection("stream: connection closed before headers")
                _list_append(raw_buf, chunk)
                header_end = _buf_find_crlf_crlf(raw_buf)
                if (header_end < 0 and len(raw_buf) > self.max_header_bytes) or header_end + 4 > self.max_header_bytes:
                    raise _err_connection("stream: response headers exceed size limit")

        var hdr_str = _buf_to_string(raw_buf, header_end + 4)
        var parsed = _parse_response(hdr_str, url_str)
        var fr = _frame_from_headers(raw_buf, header_end)
        var cl = fr.length if fr.kind == FRAME_LENGTH else -1
        if parsed.status_code == 204 or parsed.status_code == 304:
            cl = 0  # no body follows, whatever Content-Length says
        var leftover = _buf_leftover(raw_buf, header_end + 4)

        var stream = StreamResponse()
        stream.status_code = parsed.status_code
        stream.ok = parsed.ok
        stream.status_text = parsed.status_text
        stream.headers = parsed.headers.copy()
        stream.url = url_str
        stream._leftover = leftover^
        stream._leftover_pos = 0
        stream._content_length = cl
        stream._body_read = 0
        stream._is_tls = is_tls
        stream._done = False
        stream._http_sock = http_sock^
        stream._tls_sock = tls_sock^
        return stream^

    # === POST ===

    def post(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform an HTTP POST request."""
        var headers = HttpHeaders()
        return self._do_request("POST", url, body.as_bytes(), headers)

    def post(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP POST request with custom headers."""
        return self._do_request("POST", url, body.as_bytes(), headers)

    def post_form(
        mut self, url: String, data: Dict[String, String]
    ) raises -> HttpResponse:
        """Perform an HTTP POST with application/x-www-form-urlencoded body."""
        var form_body = _encode_params(data)
        var headers = HttpHeaders()
        headers.add("Content-Type", "application/x-www-form-urlencoded")
        return self._do_request("POST", url, form_body.as_bytes(), headers)

    def post_multipart(
        mut self, url: String, fields: Dict[String, String]
    ) raises -> HttpResponse:
        """POST multipart/form-data with string fields.

        Each field in `fields` is encoded as a form-data part. The boundary is
        random, so it cannot collide with field content.
        """
        var boundary = "MojoHTTPBoundary" + _hex(csprng_bytes(12))
        var buf = List[UInt8](capacity=512)
        for key in fields.keys():
            var value = fields[key]
            _append_str(buf, "--")
            _append_str(buf, boundary)
            _append_str(buf, "\r\nContent-Disposition: form-data; name=\"")
            _append_str(buf, key)
            _append_str(buf, "\"\r\n\r\n")
            _append_str(buf, value)
            _append_str(buf, "\r\n")
        _append_str(buf, "--")
        _append_str(buf, boundary)
        _append_str(buf, "--\r\n")
        var body = String(unsafe_from_utf8=buf)
        var headers = HttpHeaders()
        headers.add("Content-Type", "multipart/form-data; boundary=" + boundary)
        return self._do_request("POST", url, body.as_bytes(), headers)

    # === PUT ===

    def put(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform an HTTP PUT request."""
        var headers = HttpHeaders()
        return self._do_request("PUT", url, body.as_bytes(), headers)

    def put(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PUT request with custom headers."""
        return self._do_request("PUT", url, body.as_bytes(), headers)

    # === DELETE ===

    def delete(mut self, url: String) raises -> HttpResponse:
        """Perform an HTTP DELETE request with no body."""
        var headers = HttpHeaders()
        return self._do_request("DELETE", url, _no_body(), headers)

    def delete(mut self, url: String, headers: HttpHeaders) raises -> HttpResponse:
        """Perform an HTTP DELETE request with custom headers."""
        return self._do_request("DELETE", url, _no_body(), headers)

    def delete(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP DELETE request with body and custom headers."""
        return self._do_request("DELETE", url, body.as_bytes(), headers)

    # === PATCH ===

    def patch(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform an HTTP PATCH request."""
        var headers = HttpHeaders()
        return self._do_request("PATCH", url, body.as_bytes(), headers)

    def patch(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PATCH request with custom headers."""
        return self._do_request("PATCH", url, body.as_bytes(), headers)

    # === HEAD ===

    def head(mut self, url: String) raises -> HttpResponse:
        """Perform an HTTP HEAD request. Returns headers with empty body."""
        var headers = HttpHeaders()
        return self._do_request("HEAD", url, _no_body(), headers)

    def head(mut self, url: String, headers: HttpHeaders) raises -> HttpResponse:
        """Perform an HTTP HEAD request with custom headers."""
        return self._do_request("HEAD", url, _no_body(), headers)

    # === OPTIONS ===

    def options(mut self, url: String) raises -> HttpResponse:
        """Perform an HTTP OPTIONS request."""
        var headers = HttpHeaders()
        return self._do_request("OPTIONS", url, _no_body(), headers)

    def options(mut self, url: String, headers: HttpHeaders) raises -> HttpResponse:
        """Perform an HTTP OPTIONS request with custom headers."""
        return self._do_request("OPTIONS", url, _no_body(), headers)

    # === Binary bodies and request() ===
    # The String overloads above forward their bytes unchanged, so a body is
    # never copied on the way in. Content-Type still defaults to
    # default_content_type ("application/json"): a binary upload sets its own
    # header, or sets default_content_type = "".

    def post(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform an HTTP POST request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("POST", url, Span(body), headers)

    def post(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP POST request with a binary body and custom headers."""
        return self._do_request("POST", url, Span(body), headers)

    def post(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform an HTTP POST request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("POST", url, body, headers)

    def post(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP POST request with a binary body and custom headers."""
        return self._do_request("POST", url, body, headers)

    def put(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform an HTTP PUT request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("PUT", url, Span(body), headers)

    def put(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PUT request with a binary body and custom headers."""
        return self._do_request("PUT", url, Span(body), headers)

    def put(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform an HTTP PUT request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("PUT", url, body, headers)

    def put(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PUT request with a binary body and custom headers."""
        return self._do_request("PUT", url, body, headers)

    def patch(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform an HTTP PATCH request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("PATCH", url, Span(body), headers)

    def patch(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PATCH request with a binary body and custom headers."""
        return self._do_request("PATCH", url, Span(body), headers)

    def patch(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform an HTTP PATCH request with a binary body."""
        var headers = HttpHeaders()
        return self._do_request("PATCH", url, body, headers)

    def patch(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP PATCH request with a binary body and custom headers."""
        return self._do_request("PATCH", url, body, headers)

    def delete(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP DELETE request with a binary body and custom headers."""
        return self._do_request("DELETE", url, Span(body), headers)

    def delete(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform an HTTP DELETE request with a binary body and custom headers."""
        return self._do_request("DELETE", url, body, headers)

    def request(
        mut self, method: String, url: String, headers: HttpHeaders = HttpHeaders()
    ) raises -> HttpResponse:
        """Perform a request with any method and no body.

        Unlike post() and the other verbs, redirects are followed for every
        method, up to max_redirects. As in Python requests: 303 turns any
        method but HEAD into a GET, 301/302 turn only POST into a GET (the body
        and the headers describing it are dropped); 307/308 keep method and
        body. Credentials are dropped when the origin changes, the body is not:
        set redirect_same_host_only, or send with the verb methods, if the body
        must not follow a redirect to another host. The method must be A-Z.
        """
        return self._follow_redirects(method, url, _no_body(), headers, True, self.max_redirects)

    def request(
        mut self,
        method: String,
        url: String,
        body: String,
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method, a body and headers (see request(method, url))."""
        return self._follow_redirects(method, url, body.as_bytes(), headers, True, self.max_redirects)

    def request(
        mut self,
        method: String,
        url: String,
        body: List[UInt8],
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method, a binary body and headers (see request(method, url))."""
        return self._follow_redirects(method, url, Span(body), headers, True, self.max_redirects)

    def request(
        mut self,
        method: String,
        url: String,
        body: Span[UInt8, _],
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method, a binary body and headers (see request(method, url))."""
        return self._follow_redirects(method, url, body, headers, True, self.max_redirects)

    # === Internal ===

    def _accept_encoding(mut self) -> String:
        """Accept-Encoding for the decoders this process could load. An absent
        header would allow any coding (RFC 9110 §12.5.3): with no decoder at
        all, ask for identity."""
        if not self._codecs_loaded:
            self._codecs = Codecs()
            self._codecs_loaded = True
        var ae = self._codecs.accept_encoding()
        return ae if ae.byte_length() > 0 else String("identity")

    def _decode_body(mut self, ce: String, addr: Int, n: Int) raises -> Optional[List[UInt8]]:
        """Decompress a body with Content-Encoding `ce`; None if `ce` is not a
        compression we handle (the body is then kept as is)."""
        _ = self._accept_encoding()  # make sure the libraries were probed
        if _eq_ignore_case(ce, "gzip") or _eq_ignore_case(ce, "x-gzip") or _eq_ignore_case(ce, "deflate"):
            if not self._codecs.zlib:
                raise missing_library("gzip" if not _eq_ignore_case(ce, "deflate") else "deflate")
            return zlib_inflate(self._codecs.zlib.value(), addr, n, not _eq_ignore_case(ce, "deflate"), self.max_response_bytes)
        if _eq_ignore_case(ce, "br"):
            if not self._codecs.brotli:
                raise missing_library("br")
            return brotli_decode(self._codecs.brotli.value(), addr, n, self.max_response_bytes)
        if _eq_ignore_case(ce, "zstd"):
            if not self._codecs.zstd:
                raise missing_library("zstd")
            return zstd_decode(self._codecs.zstd.value(), addr, n, self.max_response_bytes)
        return None

    def _follow_redirects(
        mut self,
        method: String,
        url: String,
        body: Span[Byte, _],
        headers: HttpHeaders,
        allow_redirects: Bool,
        max_redirects: Int,
    ) raises -> HttpResponse:
        """Run the redirect chain under one total_timeout_secs deadline."""
        self._deadline_begin()
        try:
            var r = self._follow_redirects_inner(
                method, url, body, headers, allow_redirects, max_redirects
            )
            self._deadline_end()
            return r^
        except e:
            self._deadline_end()
            raise e^

    def _follow_redirects_inner(
        mut self,
        method: String,
        url: String,
        body: Span[Byte, _],
        headers: HttpHeaders,
        allow_redirects: Bool,
        max_redirects: Int,
    ) raises -> HttpResponse:
        """Perform a request and follow HTTP redirects up to max_redirects hops.

        Redirect semantics:
        - 301/302/303: follow with GET, discard body
        - 307/308:     follow with original method and body
        - Authorization, Cookie and Proxy-Authorization are stripped when the
          scheme, host or port changes
        - response.history contains all intermediate responses
        - response.url is the final URL after all redirects
        """
        if not allow_redirects:
            return self._do_request(method, url, body, headers)

        var current_method = method
        var current_url = url
        var current_body = body
        var current_headers = headers.copy()
        var history = List[HttpResponse]()

        for _ in range(max_redirects + 1):
            var resp = self._do_request(
                current_method, current_url, current_body, current_headers
            )
            var sc = resp.status_code
            if sc != 301 and sc != 302 and sc != 303 and sc != 307 and sc != 308:
                resp.history = history^
                return resp^

            # Phase 11B: if follow_redirects=False, return the redirect response as-is
            if not self.follow_redirects:
                resp.history = history^
                return resp^

            var location = resp.headers.get("Location")
            if location.byte_length() == 0:
                # No Location header — return as-is
                resp.history = history^
                return resp^

            var next_url = _resolve_url(current_url, location)

            # Determine next method and body
            var next_method = current_method
            var next_body = current_body
            var drop_body = False
            if (sc == 303 and current_method != "HEAD") or (
                (sc == 301 or sc == 302) and current_method == "POST"
            ):
                # Convert to GET, drop body (python requests behaviour: 303
                # rewrites every method but HEAD, 301/302 only POST)
                next_method = "GET"
                next_body = body[0:0]
                drop_body = True

            var base_parsed = parse_url(current_url)
            var next_parsed = parse_url(next_url)
            if base_parsed.host != next_parsed.host and self.redirect_same_host_only:
                # Phase 11B: redirect_same_host_only — stop on cross-host redirects
                resp.history = history^
                return resp^
            var next_headers = _redirect_headers(current_headers, base_parsed, next_parsed)
            if drop_body:
                next_headers = _without_body_headers(next_headers^)

            history.append(resp^)
            current_method = next_method
            current_url = next_url
            current_body = next_body
            current_headers = next_headers^

        raise _err_redirect(max_redirects)

    # -------------------------------------------------------------------------
    # Deadline, limits and retries
    # -------------------------------------------------------------------------

    def _deadline_begin(mut self) raises:
        """Start the total-timeout clock for the outermost call; nested calls
        (redirect hops, retries) share it."""
        if self._deadline_depth == 0:
            if self.total_timeout_secs < 0 or self.total_timeout_ms < 0:
                raise _err_validation("total_timeout_secs and total_timeout_ms must be >= 0")
            if self.max_retries < 0 or self.retry_backoff_ms < 0:
                raise _err_validation("max_retries and retry_backoff_ms must be >= 0")
            if self.max_response_bytes <= 0 or self.max_header_bytes <= 0 or self.max_batch_bytes <= 0:
                raise _err_validation("max_response_bytes, max_header_bytes and max_batch_bytes must be > 0")
            if self.max_connections_per_host < 1:
                raise _err_validation("max_connections_per_host must be >= 1")
            var total_ms = min(self.total_timeout_ms, 1_000_000_000_000)
            if total_ms == 0:
                total_ms = min(self.total_timeout_secs, 1_000_000_000) * 1000
            if total_ms > 0:
                self._deadline_ns = Int(perf_counter_ns()) + total_ms * 1_000_000
            else:
                self._deadline_ns = 0
        self._deadline_depth += 1

    def _may_replay(self, method: String) -> Bool:
        """Whether a request that failed on a pooled connection may be sent again
        on a new one. The server may already have processed it, so POST/PATCH
        are only replayed with retry_non_idempotent (as Go's net/http does)."""
        return self.retry_non_idempotent or _is_idempotent(method)

    def _deadline_end(mut self):
        self._deadline_depth -= 1
        if self._deadline_depth == 0:
            self._deadline_ns = 0

    def _limits(self) -> _Limits:
        return _Limits(
            self.max_response_bytes, self.max_header_bytes, self._deadline_ns, self._timeout_ms
        )

    def _connect_timeout(self) raises -> Int:
        """Socket timeout (ms) for a new connection, capped to the time left."""
        if self._deadline_ns == 0:
            return self._timeout_ms
        return min(self._timeout_ms, _ms_left(self._deadline_ns))

    def _do_request(
        mut self,
        method: String,
        url_str: String,
        body: Span[Byte, _],
        extra_headers: HttpHeaders,
    ) raises -> HttpResponse:
        """Perform one request: retries (max_retries) inside the total deadline."""
        self._deadline_begin()
        try:
            var r = self._request_with_retries(method, url_str, body, extra_headers)
            self._deadline_end()
            return r^
        except e:
            var es = String(e)
            var now = Int(perf_counter_ns())
            # A read capped to the deadline can end just before the instant.
            var expired = self._deadline_ns != 0 and (
                now >= self._deadline_ns
                or (now + _DEADLINE_SLACK_NS >= self._deadline_ns and _str_contains(es, "timed out"))
            )
            self._deadline_end()
            if expired and not es.startswith(ERR_TIMEOUT):
                # A socket timeout capped to the deadline surfaces as a raw
                # "timed out" error: report it as the deadline it was.
                raise _err_timeout("total timeout exceeded (" + es + ")")
            raise e^

    def _request_with_retries(
        mut self,
        method: String,
        url_str: String,
        body: Span[Byte, _],
        extra_headers: HttpHeaders,
    ) raises -> HttpResponse:
        var may_retry = self.max_retries > 0 and (
            self.retry_non_idempotent or _is_idempotent(method)
        )
        var attempt = 0
        while True:
            var wait_ms = -1
            try:
                var resp = self._do_request_once(method, url_str, body, extra_headers)
                if not may_retry or attempt >= self.max_retries or not _is_retryable_status(
                    resp.status_code
                ):
                    return resp^
                wait_ms = _retry_after_ms(resp.headers.get("Retry-After"))
                var d = wait_ms if wait_ms >= 0 else _backoff_ms(self.retry_backoff_ms, attempt)
                if self._deadline_ns != 0 and Int(perf_counter_ns()) + d * 1_000_000 >= self._deadline_ns:
                    return resp^  # no time to wait: the caller still gets the status
                wait_ms = d
            except e:
                if not may_retry or attempt >= self.max_retries or not _is_transient(String(e)):
                    raise e^
            var delay = wait_ms if wait_ms >= 0 else _backoff_ms(self.retry_backoff_ms, attempt)
            if self._deadline_ns != 0:
                if Int(perf_counter_ns()) + delay * 1_000_000 >= self._deadline_ns:
                    raise _err_timeout("total timeout exceeded before retry " + String(attempt + 1))
            sleep(Float64(delay) / 1000.0)
            attempt += 1

    def _build_request_bytes(
        mut self,
        method: String,
        url: Url,
        body: Span[Byte, _],
        extra_headers: HttpHeaders,
    ) raises -> List[UInt8]:
        """The HTTP/1.1 request for `method` and `url`: request line, default
        and caller headers, jar cookies and body, ready to send."""
        # Build the request into a byte buffer (linear, not quadratic)
        var req_buf = List[UInt8](capacity=512)
        _append_str(req_buf, method)
        _append_str(req_buf, " ")
        _append_str(req_buf, url.request_path())
        _append_str(req_buf, " HTTP/1.1\r\n")
        # A header the caller gives replaces the client's default rather than
        # adding a second one: two Host headers are a 400 (RFC 9112 3.2), and
        # a signed request (AWS SigV4) signs the Host it sends itself.
        if not extra_headers.has("Host"):
            _append_str(req_buf, "Host: ")
            _append_str(req_buf, url.host_header())
            _append_str(req_buf, "\r\n")
        if not extra_headers.has("User-Agent"):
            _append_str(req_buf, "User-Agent: ")
            _append_str(req_buf, self.user_agent)
            _append_str(req_buf, "\r\n")
        if not extra_headers.has("Accept"):
            _append_str(req_buf, "Accept: */*\r\n")
        if self.decompress and not extra_headers.has("Accept-Encoding"):
            _append_str(req_buf, "Accept-Encoding: " + self._accept_encoding() + "\r\n")
        if not extra_headers.has("Connection"):
            _append_str(req_buf, "Connection: keep-alive\r\n")

        # Add Content-Length and Content-Type for non-empty bodies
        if len(body) > 0:
            _append_str(req_buf, "Content-Length: ")
            _append_str(req_buf, String(len(body)))
            _append_str(req_buf, "\r\n")
            if (
                not extra_headers.has("Content-Type")
                and self.default_content_type.byte_length() > 0
            ):
                _append_str(req_buf, "Content-Type: " + self.default_content_type + "\r\n")
        elif method == "POST" or method == "PUT" or method == "PATCH":
            # These methods define a meaning for a body, so an empty one is
            # still announced (RFC 9110 8.6); S3 and others answer a PUT
            # without Content-Length with 411 Length Required.
            _append_str(req_buf, "Content-Length: 0\r\n")

        # Auto-send cookies from jar for this host
        var jar_cookie = self._jar_cookie_for(url.host, url.request_path(), url.scheme == "https")
        if jar_cookie.byte_length() > 0 and not extra_headers.has("Cookie"):
            _append_str(req_buf, "Cookie: ")
            _append_str(req_buf, jar_cookie)
            _append_str(req_buf, "\r\n")

        # Add extra headers (a caller's Content-Length would be a second one
        # when the client wrote its own above: duplicates are a 400 on nginx)
        var wrote_cl = len(body) > 0 or method == "POST" or method == "PUT" or method == "PATCH"
        for i in range(len(extra_headers)):
            if wrote_cl and _eq_ignore_case(extra_headers._keys[i], "Content-Length"):
                continue
            _append_str(req_buf, extra_headers._keys[i])
            _append_str(req_buf, ": ")
            _append_str(req_buf, extra_headers._values[i])
            _append_str(req_buf, "\r\n")

        _append_str(req_buf, "\r\n")  # End of headers

        # Append body if present
        if len(body) > 0:
            req_buf.extend(body)
        return req_buf^

    def _finish_response(
        mut self,
        var raw_bytes: List[UInt8],
        url: Url,
        url_str: String,
        mut reusable: Bool,
    ) raises -> HttpResponse:
        """Turn one complete raw HTTP/1.1 response into an HttpResponse:
        parse, decompress, store cookies. `reusable` tells whether the
        connection can go back to the pool (framing was unambiguous)."""
        if len(raw_bytes) == 0:
            raise _err_connection("empty response from server")

        # Convert to string and parse
        # Decide reuse before the String is built so the raw buffer is not kept alive
        reusable = _connection_reusable(raw_bytes)
        var raw_response = String(unsafe_from_utf8=raw_bytes)
        var parsed = _parse_response(raw_response, url_str, self.max_response_bytes)

        # Decompress body if Content-Encoding is set.
        # Phase 14: use _ptr variants — decompress directly from the body's
        # internal byte buffer without an intermediate List[UInt8] copy.
        var ce = parsed.headers.get("Content-Encoding")
        if self.decompress and ce.byte_length() > 0:
            var body_bytes = parsed.body.as_bytes()
            var decoded = self._decode_body(ce, Int(body_bytes.unsafe_ptr()), len(body_bytes))
            if decoded:
                parsed.body = String(unsafe_from_utf8=decoded.take())

        # Store Set-Cookie headers in the cookie jar
        for sc in parsed.headers.get_all("Set-Cookie"):
            self._jar_store(url.host, url.request_path(), url.scheme == "https", sc)
        return parsed^

    def _do_request_once(
        mut self,
        method: String,
        url_str: String,
        body: Span[Byte, _],
        extra_headers: HttpHeaders,
    ) raises -> HttpResponse:
        """One attempt of a request (no retries)."""

        # Step 0: Validate inputs to prevent injection attacks
        _validate_method(method)
        for i in range(len(extra_headers)):
            _validate_header_key(extra_headers._keys[i])
            _validate_header_value(extra_headers._values[i])

        # Step 1: Parse URL
        var url = parse_url(url_str)
        _validate_path(url.request_path())

        # Step 2: Build HTTP request into a byte buffer (linear, not quadratic)
        var req_buf = self._build_request_bytes(method, url, body, extra_headers)

        # Step 3: Send request and receive response (TLS or plain TCP)
        var raw_bytes = List[UInt8]()
        var conn_key = url.host + ":" + String(url.port)
        # HEAD responses have no body — stop reading after headers
        var skip_body = (method == "HEAD")

        var tls_hit  = -1
        var http_hit = -1
        var h2_hit   = -1

        if url.scheme == "https":
            # Lazy-load CA bundle (once per HttpClient lifetime)
            if not self._ca_loaded:
                self._ca_bundle = load_system_ca_bundle()
                self._ca_loaded = True

            # Phase 1: try to reuse a cached H2 slot
            var now_h2 = _unix_time_secs()
            for i in range(4):
                if self._h2_keys[i] == conn_key and self._h2_times[i] > Int64(0):
                    var idle = Int(now_h2 - self._h2_times[i])
                    if idle > self.pool_idle_timeout_secs:
                        self._h2_close_slot(i)
                        continue
                    h2_hit = i
                    break
            if h2_hit >= 0:
                try:
                    var h2_resp = self._h2_do_request(h2_hit, method, url, body, extra_headers)
                    self._h2_touch(h2_hit)
                    return h2_resp^
                except e:
                    self._h2_close_slot(h2_hit)
                    h2_hit = -1
                    if _is_fatal_reuse_error(String(e)) or not self._may_replay(method):
                        raise e^

            # Phase 2: try to reuse a cached H1 TLS slot
            var now_tls = _unix_time_secs()
            for i in range(4):
                if self._tls_keys[i] == conn_key and self._tls_times[i] > Int64(0):
                    var idle_secs = Int(now_tls - self._tls_times[i])
                    if idle_secs > self.pool_idle_timeout_secs:
                        self._tls_close_slot(i)
                        continue
                    tls_hit = i
                    break
            if tls_hit >= 0:
                try:
                    raw_bytes = self._tls_try_reuse(tls_hit, req_buf, skip_body)
                    self._tls_times[tls_hit] = _unix_time_secs()
                except e:
                    self._tls_close_slot(tls_hit)
                    tls_hit = -1
                    if _is_fatal_reuse_error(String(e)) or not self._may_replay(method):
                        raise e^

            # Phase 3: new connection with ALPN ["h2", "http/1.1"]
            if h2_hit < 0 and tls_hit < 0:
                var alpn = List[String]()
                alpn.append("h2")
                alpn.append("http/1.1")
                var tcp_sock = self._tcp_connect(url.host, url.port, "https")
                var new_tls  = TlsSocket(tcp_sock.detach())
                new_tls.connect(url.host, self._ca_bundle, alpn_protocols=alpn)
                var proto = new_tls.negotiated_protocol()

                if proto == "h2":
                    # Complete H2 preface + SETTINGS, store in H2 pool, return
                    var new_h2 = Http2Conn()
                    new_h2._tls = new_tls^
                    h2_preface_and_settings_exchange(new_h2)
                    var evict = self._h2_evict_slot()
                    if self._h2_times[evict] > Int64(0):
                        self._h2_close_slot(evict)
                    self._h2_keys[evict]  = conn_key
                    self._h2_times[evict] = _unix_time_secs()
                    if evict == 0:
                        self._h2_conn0 = new_h2^
                    elif evict == 1:
                        self._h2_conn1 = new_h2^
                    elif evict == 2:
                        self._h2_conn2 = new_h2^
                    else:
                        self._h2_conn3 = new_h2^
                    h2_hit = evict
                    var h2_resp = self._h2_do_request(h2_hit, method, url, body, extra_headers)
                    self._h2_touch(h2_hit)
                    return h2_resp^
                else:
                    # "http/1.1", or no ALPN answer at all (TLS 1.2 servers without
                    # ALPN, TLS 1.3 servers without h2): HTTP/2 over TLS is only ever
                    # chosen through ALPN (RFC 9113 3.2), so this is HTTP/1.1 on the
                    # connection we have. A preface probe cost a second handshake.
                    _ = new_tls.send(req_buf)
                    raw_bytes = _recv_tls_keepalive(new_tls, skip_body, self._limits())
                    tls_hit = self._tls_put(conn_key, new_tls^)
        else:
            # Plain HTTP
            # Phase 1: try to reuse a cached HTTP slot (skip idle-expired slots)
            var now_http = _unix_time_secs()
            for i in range(4):
                if self._http_keys[i] == conn_key and self._http_times[i] > Int64(0):
                    var idle_secs = Int(now_http - self._http_times[i])
                    if idle_secs > self.pool_idle_timeout_secs:
                        self._http_close_slot(i)
                        continue
                    http_hit = i
                    break
            if http_hit >= 0:
                try:
                    var request = String(unsafe_from_utf8=req_buf.copy())
                    raw_bytes = self._http_try_reuse(http_hit, request, skip_body)
                    self._http_times[http_hit] = _unix_time_secs()
                except e:
                    self._http_close_slot(http_hit)
                    http_hit = -1
                    if _is_fatal_reuse_error(String(e)) or not self._may_replay(method):
                        raise e^

            # Phase 2: new HTTP connection if no reuse
            if http_hit < 0:
                var new_sock = self._tcp_connect(url.host, url.port)
                var request = String(unsafe_from_utf8=req_buf)
                _ = new_sock.send(request)
                raw_bytes = _recv_http_keepalive(new_sock, skip_body, self._limits())
                http_hit = self._http_put(conn_key, new_sock^)

        var reusable = False
        var parsed = self._finish_response(raw_bytes^, url, url_str, reusable)

        # If the server asked to close, or its framing was ambiguous, evict the slot we just used
        var conn_hdr = parsed.headers.get("Connection")
        if _eq_ignore_case(conn_hdr, "close") or not reusable:
            if url.scheme == "https":
                self._tls_close_slot(tls_hit)
            else:
                self._http_close_slot(http_hit)

        return parsed^

    # -------------------------------------------------------------------------
    # LRU-4 Pool Helpers — HTTP
    # -------------------------------------------------------------------------

    def _http_evict_slot(self) -> Int:
        """Return index of best HTTP pool slot to evict.

        Priority: (1) unused slot, (2) idle-expired slot, (3) LRU slot.
        """
        var now = _unix_time_secs()
        for i in range(4):
            if self._http_times[i] == Int64(0):
                return i
        for i in range(4):
            if Int(now - self._http_times[i]) > self.pool_idle_timeout_secs:
                return i
        var lru = 0
        for i in range(1, 4):
            if self._http_times[i] < self._http_times[lru]:
                lru = i
        return lru

    def _http_close_slot(mut self, i: Int):
        """Close socket in HTTP pool slot i and mark slot unused."""
        if i == 0:
            self._http_sock0.close()
        elif i == 1:
            self._http_sock1.close()
        elif i == 2:
            self._http_sock2.close()
        else:
            self._http_sock3.close()
        self._http_times[i] = Int64(0)
        self._http_keys[i] = String("")

    def _http_try_reuse(
        mut self, i: Int, request: String, skip_body: Bool
    ) raises -> List[UInt8]:
        """Send request and recv response on HTTP pool slot i (raises on failure)."""
        var lim = self._limits()
        if i == 0:
            _ = self._http_sock0.send(request)
            return _recv_http_keepalive(self._http_sock0, skip_body, lim)
        elif i == 1:
            _ = self._http_sock1.send(request)
            return _recv_http_keepalive(self._http_sock1, skip_body, lim)
        elif i == 2:
            _ = self._http_sock2.send(request)
            return _recv_http_keepalive(self._http_sock2, skip_body, lim)
        else:
            _ = self._http_sock3.send(request)
            return _recv_http_keepalive(self._http_sock3, skip_body, lim)

    # -------------------------------------------------------------------------
    # LRU-4 Pool Helpers — TLS
    # -------------------------------------------------------------------------

    def _tls_put(mut self, key: String, var sock: TlsSocket) -> Int:
        """Store a live HTTP/1.1 TLS connection in the pool (evicting the
        least useful slot) and return its slot."""
        var evict = self._tls_evict_slot()
        if self._tls_times[evict] > Int64(0):
            self._tls_close_slot(evict)
        self._tls_keys[evict] = key
        self._tls_times[evict] = _unix_time_secs()
        if evict == 0:
            self._tls_sock0 = sock^
        elif evict == 1:
            self._tls_sock1 = sock^
        elif evict == 2:
            self._tls_sock2 = sock^
        else:
            self._tls_sock3 = sock^
        return evict

    def _http_put(mut self, key: String, var sock: TcpSocket) -> Int:
        """Store a live plain-HTTP connection in the pool (evicting the least
        useful slot) and return its slot."""
        var evict = self._http_evict_slot()
        if self._http_times[evict] > Int64(0):
            self._http_close_slot(evict)
        self._http_keys[evict] = key
        self._http_times[evict] = _unix_time_secs()
        if evict == 0:
            self._http_sock0 = sock^
        elif evict == 1:
            self._http_sock1 = sock^
        elif evict == 2:
            self._http_sock2 = sock^
        else:
            self._http_sock3 = sock^
        return evict

    def _tls_evict_slot(self) -> Int:
        """Return index of best TLS pool slot to evict.

        Priority: (1) unused slot, (2) idle-expired slot, (3) LRU slot.
        """
        var now = _unix_time_secs()
        for i in range(4):
            if self._tls_times[i] == Int64(0):
                return i
        for i in range(4):
            if Int(now - self._tls_times[i]) > self.pool_idle_timeout_secs:
                return i
        var lru = 0
        for i in range(1, 4):
            if self._tls_times[i] < self._tls_times[lru]:
                lru = i
        return lru

    def _tls_close_slot(mut self, i: Int):
        """Close socket in TLS pool slot i and mark slot unused."""
        try:
            if i == 0:
                self._tls_sock0.close()
            elif i == 1:
                self._tls_sock1.close()
            elif i == 2:
                self._tls_sock2.close()
            else:
                self._tls_sock3.close()
        except:
            pass
        self._tls_times[i] = Int64(0)
        self._tls_keys[i] = String("")

    def _tls_try_reuse(
        mut self, i: Int, req_buf: List[UInt8], skip_body: Bool
    ) raises -> List[UInt8]:
        """Send request and recv response on TLS pool slot i (raises on failure)."""
        var lim = self._limits()
        if i == 0:
            _ = self._tls_sock0.send(req_buf)
            return _recv_tls_keepalive(self._tls_sock0, skip_body, lim)
        elif i == 1:
            _ = self._tls_sock1.send(req_buf)
            return _recv_tls_keepalive(self._tls_sock1, skip_body, lim)
        elif i == 2:
            _ = self._tls_sock2.send(req_buf)
            return _recv_tls_keepalive(self._tls_sock2, skip_body, lim)
        else:
            _ = self._tls_sock3.send(req_buf)
            return _recv_tls_keepalive(self._tls_sock3, skip_body, lim)

    # -------------------------------------------------------------------------
    # LRU-4 Pool Helpers — H2
    # -------------------------------------------------------------------------

    def _h2_evict_slot(self) -> Int:
        """Return index of best H2 pool slot to evict (unused > idle-expired > LRU)."""
        var now = _unix_time_secs()
        for i in range(4):
            if self._h2_times[i] == Int64(0):
                return i
        for i in range(4):
            if Int(now - self._h2_times[i]) > self.pool_idle_timeout_secs:
                return i
        var lru = 0
        for i in range(1, 4):
            if self._h2_times[i] < self._h2_times[lru]:
                lru = i
        return lru

    def _h2_close_slot(mut self, i: Int):
        """Close H2 conn in pool slot i and mark slot unused."""
        if self._h2_times[i] == Int64(0) and self._h2_keys[i].byte_length() == 0:
            return  # already closed
        try:
            if i == 0:
                self._h2_conn0.close()
            elif i == 1:
                self._h2_conn1.close()
            elif i == 2:
                self._h2_conn2.close()
            else:
                self._h2_conn3.close()
        except:
            pass
        self._h2_times[i] = Int64(0)
        self._h2_keys[i]  = String("")

    def _h2_touch(mut self, slot: Int):
        """After a request on H2 slot `slot`: mark it fresh, or drop it if the
        server sent GOAWAY (it takes no new streams)."""
        var goaway: Bool
        if slot == 0:
            goaway = self._h2_conn0._goaway
        elif slot == 1:
            goaway = self._h2_conn1._goaway
        elif slot == 2:
            goaway = self._h2_conn2._goaway
        else:
            goaway = self._h2_conn3._goaway
        if goaway:
            self._h2_close_slot(slot)
        else:
            self._h2_times[slot] = _unix_time_secs()

    def _h2_do_request(
        mut self,
        slot:          Int,
        method:        String,
        url:           Url,
        body:          Span[Byte, _],
        extra_headers: HttpHeaders,
    ) raises -> HttpResponse:
        """Execute one HTTP/2 request on H2 pool slot `slot`.

        Builds the HPACK header list (authority, user-agent, accept,
        accept-encoding, content-length/type, cookies, extra headers),
        calls h2_do_request(), converts the result tuple to HttpResponse,
        decompresses the body if Content-Encoding is set, and stores any
        Set-Cookie headers in the cookie jar.

        The `connection` header is intentionally omitted — it is forbidden
        in HTTP/2 (RFC 7540 §8.1.2.2).

        Args:
            slot:          H2 pool slot index (0–3).
            method:        HTTP method ("GET", "POST", etc.).
            url:           Parsed request URL.
            body:          Request body bytes (empty for GET/HEAD).
            extra_headers: Caller-supplied extra headers.

        Raises:
            Error on GOAWAY, RST_STREAM, TLS failure, or decompression error.
        """
        var h2_hdrs = self._h2_build_headers(url, body, extra_headers)
        var body_bytes = List[UInt8](capacity=len(body))
        body_bytes.extend(body)

        # ── Call h2_do_request on the correct pool slot ───────────────────
        var result: Tuple[Int, List[HpackHeader], List[UInt8]]
        var mb = self.max_response_bytes
        var mh = self.max_header_bytes
        var dl = self._deadline_ns
        var ts = self._timeout_ms
        try:
            result = self._h2_run(slot, method, url, h2_hdrs, body_bytes, mb, mh, dl, ts)
        except e:
            # A failed exchange can leave the connection half-read: never reuse it.
            self._h2_close_slot(slot)
            raise e^

        return self._h2_response(url, result[0], result[1], result[2])

    def _h2_run(
        mut self,
        slot: Int,
        method: String,
        url: Url,
        h2_hdrs: List[HpackHeader],
        body_bytes: List[UInt8],
        mb: Int,
        mh: Int,
        dl: Int,
        ts: Int,
    ) raises -> Tuple[Int, List[HpackHeader], List[UInt8]]:
        var result: Tuple[Int, List[HpackHeader], List[UInt8]]
        if slot == 0:
            self._h2_conn0._timeout_ms = ts
            result = h2_do_request(self._h2_conn0, method, url.request_path(),
                                   h2_hdrs, body_bytes, mb, mh, dl)
        elif slot == 1:
            self._h2_conn1._timeout_ms = ts
            result = h2_do_request(self._h2_conn1, method, url.request_path(),
                                   h2_hdrs, body_bytes, mb, mh, dl)
        elif slot == 2:
            self._h2_conn2._timeout_ms = ts
            result = h2_do_request(self._h2_conn2, method, url.request_path(),
                                   h2_hdrs, body_bytes, mb, mh, dl)
        else:
            self._h2_conn3._timeout_ms = ts
            result = h2_do_request(self._h2_conn3, method, url.request_path(),
                                   h2_hdrs, body_bytes, mb, mh, dl)
        return result^

    def _h2_build_headers(
        mut self, url: Url, body: Span[Byte, _], extra_headers: HttpHeaders
    ) -> List[HpackHeader]:
        """HPACK header list for one request: authority, user-agent, accept,
        accept-encoding, content-length/type, cookies, extra headers. The
        :method, :path and :scheme pseudo-headers are added by h2_request."""
        # ── Build HPACK header list ───────────────────────────────────────
        # :method, :path, :scheme are prepended by h2_do_request itself.
        var h2_hdrs = List[HpackHeader]()

        # :authority — host:port equivalent in HTTP/2
        h2_hdrs.append(HpackHeader(":authority", url.host_header()))

        # user-agent (unless caller overrides)
        if not extra_headers.has("User-Agent"):
            h2_hdrs.append(HpackHeader("user-agent", self.user_agent))

        # accept (unless caller overrides)
        if not extra_headers.has("Accept"):
            h2_hdrs.append(HpackHeader("accept", "*/*"))

        # accept-encoding (unless caller overrides)
        if self.decompress and not extra_headers.has("Accept-Encoding"):
            h2_hdrs.append(HpackHeader("accept-encoding", self._accept_encoding()))

        # content-length and content-type for non-empty bodies
        if len(body) > 0:
            h2_hdrs.append(HpackHeader("content-length", String(len(body))))
            if (
                not extra_headers.has("Content-Type")
                and self.default_content_type.byte_length() > 0
            ):
                h2_hdrs.append(HpackHeader("content-type", self.default_content_type))

        # cookies from jar
        var jar_cookie = self._jar_cookie_for(
            url.host, url.request_path(), url.scheme == "https"
        )
        if jar_cookie.byte_length() > 0 and not extra_headers.has("Cookie"):
            h2_hdrs.append(HpackHeader("cookie", jar_cookie))

        # extra headers from caller — H2 requires lowercase header names (RFC 7540 §8.1.2)
        for i in range(len(extra_headers)):
            var raw_key = extra_headers._keys[i]
            var kb = raw_key.as_bytes()
            var low = List[UInt8](capacity=len(kb))
            for j in range(len(kb)):
                var b = kb[j]
                if b >= 65 and b <= 90:
                    low.append(b + 32)
                else:
                    low.append(b)
            var name = String(unsafe_from_utf8=low)
            # :authority already says what Host would, and HTTP/2 forbids
            # connection-specific fields (RFC 9113 8.2.2): a caller's
            # HTTP/1.1-style headers must not reset the stream.
            if (
                name == "host" or name == "connection" or name == "keep-alive"
                or name == "proxy-connection" or name == "transfer-encoding"
                or name == "upgrade"
            ):
                continue
            # the client's own content-length (above) is computed from the body
            if name == "content-length" and len(body) > 0:
                continue
            h2_hdrs.append(HpackHeader(name, extra_headers._values[i]))

        return h2_hdrs^

    def _h2_response(
        mut self,
        url: Url,
        status: Int,
        resp_headers: List[HpackHeader],
        resp_body: List[UInt8],
    ) raises -> HttpResponse:
        """Turn a raw HTTP/2 result into an HttpResponse: headers, body
        decompression, Set-Cookie into the jar."""
        # ── Build HttpResponse ────────────────────────────────────────────
        var resp = HttpResponse()
        resp.status_code = status
        resp.status_text = String("")   # HTTP/2 has no reason phrase
        resp.url         = url.scheme + "://" + url.host_header() + url.request_path()
        resp.ok          = (status >= 200 and status < 300)
        for i in range(len(resp_headers)):
            resp.headers.add(resp_headers[i].name, resp_headers[i].value)

        # ── Decompress body (same encodings as _do_request) ───────────────
        # HTTP/2 headers are lowercase; use case-insensitive compare.
        # Convert resp_body → String first so as_bytes().unsafe_ptr() matches
        # the proven H1 decompression path exactly.
        var ce = resp.headers.get("content-encoding") if self.decompress else String("")
        if ce.byte_length() > 0:
            var body_str   = String(unsafe_from_utf8=resp_body)
            var body_bytes = body_str.as_bytes()
            var decoded = self._decode_body(ce, Int(body_bytes.unsafe_ptr()), len(body_bytes))
            if decoded:
                resp.body = String(unsafe_from_utf8=decoded.take())
            else:
                resp.body = body_str
        else:
            resp.body = String(unsafe_from_utf8=resp_body)

        # ── Store Set-Cookie headers in jar ───────────────────────────────
        for sc in resp.headers.get_all("set-cookie"):
            self._jar_store(url.host, url.request_path(),
                            url.scheme == "https", sc)

        return resp^

    # -------------------------------------------------------------------------
    # Proxy CONNECT helper
    # -------------------------------------------------------------------------

    def _tcp_connect(
        mut self, target_host: String, target_port: Int, scheme: String = "http"
    ) raises -> TcpSocket:
        """Return a TcpSocket connected to target_host:target_port.

        If self.proxy_url is set, or if HTTP_PROXY / HTTPS_PROXY env vars are
        set (Phase 13B), connects through an HTTP CONNECT proxy tunnel.
        NO_PROXY env var is respected (comma-separated hostnames / .suffixes).
        trust_env = False ignores all three variables (proxy_url still applies).

        If no proxy is configured, connects directly (normal behaviour).
        """
        self.connections_opened += 1
        # Determine effective proxy URL: field takes priority over env vars
        var effective_proxy = self.proxy_url
        if effective_proxy.byte_length() == 0 and self.trust_env:
            # Phase 13B: auto-detect from environment
            if scheme == "https":
                effective_proxy = _getenv("HTTPS_PROXY")
                if effective_proxy.byte_length() == 0:
                    effective_proxy = _getenv("https_proxy")
            if effective_proxy.byte_length() == 0:
                effective_proxy = _getenv("HTTP_PROXY")
                if effective_proxy.byte_length() == 0:
                    effective_proxy = _getenv("http_proxy")

        # Check NO_PROXY — bypass proxy for matching hosts
        if effective_proxy.byte_length() > 0 and self.trust_env:
            var no_proxy = _getenv("NO_PROXY")
            if no_proxy.byte_length() == 0:
                no_proxy = _getenv("no_proxy")
            if _no_proxy_matches(target_host, no_proxy):
                effective_proxy = String("")

        if effective_proxy.byte_length() == 0:
            # Direct connection — existing behaviour
            var sock = TcpSocket()
            sock.connect(
                target_host,
                target_port,
                reject_private_ips=not self.allow_private_ips,
                timeout_ms=self._connect_timeout(),
            )
            return sock^

        # Parse effective proxy URL → proxy host + port
        var proxy_parsed = parse_url(effective_proxy)
        var proxy_host = proxy_parsed.host
        var proxy_port = proxy_parsed.port

        # Connect TCP to the proxy (proxy itself is trusted — allow private IPs)
        var sock = TcpSocket()
        sock.connect(
            proxy_host,
            proxy_port,
            reject_private_ips=False,
            timeout_ms=self._connect_timeout(),
        )

        # Send CONNECT request
        var connect_req = (
            "CONNECT "
            + target_host
            + ":"
            + String(target_port)
            + " HTTP/1.1\r\nHost: "
            + target_host
            + ":"
            + String(target_port)
            + "\r\n\r\n"
        )
        _ = sock.send(connect_req)

        # Read proxy response until "\r\n\r\n"
        var resp_buf = unsafe_alloc[UInt8](4096)
        var resp_len = 0
        var found_end = False
        while not found_end and resp_len < 4096:
            var n = external_call["recv", Int](
                sock.fd, Int(resp_buf.unsafe_offset(resp_len)), 4096 - resp_len, Int32(0)
            )
            if n <= 0:
                resp_buf.unsafe_free()
                raise _err_connection("proxy CONNECT: connection closed before response")
            resp_len += n
            # Check for end of headers: \r\n\r\n
            if resp_len >= 4:
                for i in range(resp_len - 3):
                    if (
                        resp_buf[unsafe_offset=i] == UInt8(13)       # \r
                        and resp_buf[unsafe_offset=i + 1] == UInt8(10)  # \n
                        and resp_buf[unsafe_offset=i + 2] == UInt8(13)  # \r
                        and resp_buf[unsafe_offset=i + 3] == UInt8(10)  # \n
                    ):
                        found_end = True
                        break

        # Convert response to String and check for 200
        var resp_bytes = List[UInt8](capacity=resp_len)
        for i in range(resp_len):
            resp_bytes.append(resp_buf[unsafe_offset=i])
        resp_buf.unsafe_free()
        var resp_str = String(unsafe_from_utf8=resp_bytes)

        # Status line: "HTTP/1.x 200 ..."
        var status_ok = False
        if resp_str.byte_length() >= 12:
            var resp_b = resp_str.as_bytes()
            # Check for "200" at position 9 (after "HTTP/1.x ")
            if (
                len(resp_b) >= 12
                and resp_b[9] == UInt8(50)   # '2'
                and resp_b[10] == UInt8(48)  # '0'
                and resp_b[11] == UInt8(48)  # '0'
            ):
                status_ok = True
        if not status_ok:
            var preview = resp_str
            raise _err_connection("proxy CONNECT failed: " + preview)

        return sock^

    # -------------------------------------------------------------------------

    def _jar_store(
        mut self, host: String, req_path: String, is_https: Bool, set_cookie: String
    ):
        """Parse Set-Cookie header value and store name=value in the jar (RFC 6265).

        Handles attributes:
          Max-Age=0  — delete existing cookie with same name (do not store)
          Max-Age=N  — store with expiry = now + N seconds
          Path=/foo  — store path scope (default: directory of the request path)
          Expires=   — absolute expiry, ignored when Max-Age is present
          Secure     — only send over HTTPS
          Domain=foo — allow subdomain matching; host_only=False
          absent     — store as session cookie (expiry = 0, never expires)
        """
        var bytes = set_cookie.as_bytes()
        var n = len(bytes)
        # Find '=' (name/value separator) and first ';' (end of name=value pair)
        var eq = -1
        var semi = n
        for i in range(n):
            if bytes[i] == UInt8(61) and eq < 0:  # '='
                eq = i
            if bytes[i] == UInt8(59):  # ';'
                semi = i
                break
        if eq < 0:
            return  # no name=value, skip
        var name_buf = List[UInt8](capacity=eq)
        for i in range(eq):
            name_buf.append(bytes[i])
        var val_buf = List[UInt8](capacity=semi - eq - 1)
        for i in range(eq + 1, semi):
            val_buf.append(bytes[i])
        # Bounded and printable only: a control character would be replayed
        # into the Cookie header, and an oversized pair would bloat every request.
        if len(name_buf) + len(val_buf) > 4096:
            return
        for c in name_buf:
            if (c < 32 and c != 9) or c == 127:
                return
        for c in val_buf:
            if (c < 32 and c != 9) or c == 127:
                return
        var name = String(unsafe_from_utf8=name_buf)
        var value = String(unsafe_from_utf8=val_buf)

        # Scan attributes
        var expiry = Int64(0)   # 0 = session cookie
        var max_age_found = False
        var max_age_val = Int64(0)
        var expires_found = False
        var expires_val = Int64(0)
        var cookie_path = _default_cookie_path(req_path)
        var secure = False
        var httponly = False
        var cookie_domain = _norm_host(host)
        var host_only = True
        var samesite = String("Lax")  # RFC 6265bis default

        var pos = semi + 1
        while pos < n:
            # skip whitespace
            while pos < n and bytes[pos] == UInt8(32):
                pos += 1
            # find end of this attribute
            var attr_end = n
            for j in range(pos, n):
                if bytes[j] == UInt8(59):  # ';'
                    attr_end = j
                    break
            var attr_len = attr_end - pos

            # Max-Age (7 chars)
            if attr_len >= 7:
                if (
                    _lc(bytes[pos]) == 109       # m
                    and _lc(bytes[pos+1]) == 97  # a
                    and _lc(bytes[pos+2]) == 120 # x
                    and bytes[pos+3] == 45       # -
                    and _lc(bytes[pos+4]) == 97  # a
                    and _lc(bytes[pos+5]) == 103 # g
                    and _lc(bytes[pos+6]) == 101 # e
                ):
                    var eq2 = -1
                    for j in range(pos, attr_end):
                        if bytes[j] == UInt8(61):
                            eq2 = j
                            break
                    if eq2 >= 0:
                        var npos = eq2 + 1
                        while npos < attr_end and bytes[npos] == UInt8(32):
                            npos += 1
                        var negative = False
                        if npos < attr_end and bytes[npos] == UInt8(45):  # '-'
                            negative = True
                            npos += 1
                        var age = Int64(0)
                        var has_digit = npos < attr_end and bytes[npos] >= 48 and bytes[npos] <= 57
                        while npos < attr_end:
                            var c = bytes[npos]
                            if c < 48 or c > 57:
                                break
                            age = age * 10 + Int64(c - 48)
                            npos += 1
                        if negative:
                            age = -age
                        # RFC 6265 5.2.2: a Max-Age that starts with no digit is ignored
                        if has_digit:
                            max_age_found = True
                            max_age_val = age

            # Path= (5 chars: "path=")
            if attr_len >= 5:
                if (
                    _lc(bytes[pos]) == 112       # p
                    and _lc(bytes[pos+1]) == 97  # a
                    and _lc(bytes[pos+2]) == 116 # t
                    and _lc(bytes[pos+3]) == 104 # h
                    and bytes[pos+4] == 61       # =
                ):
                    var path_start = pos + 5
                    var path_buf = List[UInt8](capacity=attr_end - path_start)
                    for j in range(path_start, attr_end):
                        path_buf.append(bytes[j])
                    if len(path_buf) > 0:
                        cookie_path = String(unsafe_from_utf8=path_buf)
                    else:
                        cookie_path = _default_cookie_path(req_path)

            # Expires= (8 chars: "expires=")
            if attr_len > 8:
                if (
                    _lc(bytes[pos]) == 101       # e
                    and _lc(bytes[pos+1]) == 120 # x
                    and _lc(bytes[pos+2]) == 112 # p
                    and _lc(bytes[pos+3]) == 105 # i
                    and _lc(bytes[pos+4]) == 114 # r
                    and _lc(bytes[pos+5]) == 101 # e
                    and _lc(bytes[pos+6]) == 115 # s
                    and bytes[pos+7] == 61       # =
                ):
                    expires_val = _parse_cookie_date(bytes, pos + 8, attr_end)
                    expires_found = expires_val != 0

            # Domain= (7 chars: "domain=")
            if attr_len >= 7:
                if (
                    _lc(bytes[pos]) == 100       # d
                    and _lc(bytes[pos+1]) == 111 # o
                    and _lc(bytes[pos+2]) == 109 # m
                    and _lc(bytes[pos+3]) == 97  # a
                    and _lc(bytes[pos+4]) == 105 # i
                    and _lc(bytes[pos+5]) == 110 # n
                    and bytes[pos+6] == 61       # =
                ):
                    var dom_start = pos + 7
                    # skip leading dot
                    if dom_start < attr_end and bytes[dom_start] == UInt8(46):
                        dom_start += 1
                    var dom_buf = List[UInt8](capacity=attr_end - dom_start)
                    for j in range(dom_start, attr_end):
                        dom_buf.append(bytes[j])
                    if len(dom_buf) > 0:
                        var d = String(unsafe_from_utf8=dom_buf)
                        # Reject single-label domains (e.g. ".com") to prevent
                        # supercookies that match any host under a TLD (S7).
                        # A valid cookie domain must contain at least one embedded dot.
                        var has_inner_dot = False
                        var d_bytes = d.as_bytes()
                        for j in range(len(d_bytes)):
                            if d_bytes[j] == UInt8(46):  # '.'
                                has_inner_dot = True
                                break
                        if not has_inner_dot:
                            return  # reject entire cookie — invalid Domain attr
                        d = _norm_host(d)  # the PSL and the host check are case-sensitive
                        # Reject public suffixes (e.g. .co.uk, .github.io)
                        # to prevent supercookies that match any registrant
                        # under the suffix (Phase 11A — PSL validation).
                        if is_public_suffix(d):
                            return  # reject entire cookie — public suffix Domain
                        # RFC 6265 §5.3 step 6: the request host must be the
                        # Domain or a subdomain of it (IP hosts: exact only).
                        var h = _norm_host(host)
                        var h_is_ip = True
                        for hb in h.as_bytes():
                            if hb != 46 and (hb < 48 or hb > 57):
                                h_is_ip = False
                        if h_is_ip or ":" in h:
                            if h != d:
                                return
                        elif not _domain_matches(h, d, False):
                            return
                        cookie_domain = d
                        host_only = False

            # Secure (6 chars, boolean flag — no '=')
            if attr_len == 6:
                if (
                    _lc(bytes[pos]) == 115       # s
                    and _lc(bytes[pos+1]) == 101 # e
                    and _lc(bytes[pos+2]) == 99  # c
                    and _lc(bytes[pos+3]) == 117 # u
                    and _lc(bytes[pos+4]) == 114 # r
                    and _lc(bytes[pos+5]) == 101 # e
                ):
                    secure = True

            # HttpOnly (8 chars, boolean flag — no '=')
            if attr_len == 8:
                if (
                    _lc(bytes[pos]) == 104       # h
                    and _lc(bytes[pos+1]) == 116 # t
                    and _lc(bytes[pos+2]) == 116 # t
                    and _lc(bytes[pos+3]) == 112 # p
                    and _lc(bytes[pos+4]) == 111 # o
                    and _lc(bytes[pos+5]) == 110 # n
                    and _lc(bytes[pos+6]) == 108 # l
                    and _lc(bytes[pos+7]) == 121 # y
                ):
                    httponly = True

            # SameSite= (9 chars: "samesite=")
            # Normalize to "Strict" / "Lax" / "None"; default "Lax" for unknown values
            if attr_len >= 9:
                if (
                    _lc(bytes[pos]) == 115       # s
                    and _lc(bytes[pos+1]) == 97  # a
                    and _lc(bytes[pos+2]) == 109 # m
                    and _lc(bytes[pos+3]) == 101 # e
                    and _lc(bytes[pos+4]) == 115 # s
                    and _lc(bytes[pos+5]) == 105 # i
                    and _lc(bytes[pos+6]) == 116 # t
                    and _lc(bytes[pos+7]) == 101 # e
                    and bytes[pos+8] == 61       # =
                ):
                    var v_start = pos + 9
                    var v_len = attr_end - v_start
                    # Normalize: "strict" → "Strict", "lax" → "Lax", "none" → "None"
                    if v_len == 6 and _lc(bytes[v_start]) == 115 and _lc(bytes[v_start+1]) == 116:
                        samesite = String("Strict")  # "strict"
                    elif v_len == 3 and _lc(bytes[v_start]) == 108:
                        samesite = String("Lax")     # "lax"
                    elif v_len == 4 and _lc(bytes[v_start]) == 110:
                        samesite = String("None")    # "none"
                    # else: leave as default "Lax" for unknown values

            pos = attr_end + 1

        # Max-Age wins when both are present (RFC 6265 5.3 step 3); an
        # Expires in the past deletes like Max-Age=0 (how servers log out).
        var delete_it = False
        if max_age_found:
            if max_age_val <= 0:
                delete_it = True
            else:
                expiry = _unix_time_secs() + max_age_val
        elif expires_found:
            if expires_val <= _unix_time_secs():
                delete_it = True
            else:
                expiry = expires_val
        if delete_it:
            # delete the existing cookie with the same name/domain/path
            for i in range(len(self._jar_names)):
                if (
                    self._jar_domains[i] == cookie_domain
                    and self._jar_names[i] == name
                    and self._jar_paths[i] == cookie_path
                ):
                    var last = len(self._jar_names) - 1
                    if i != last:
                        self._jar_domains[i] = self._jar_domains[last]
                        self._jar_names[i] = self._jar_names[last]
                        self._jar_values[i] = self._jar_values[last]
                        self._jar_expiries[i] = self._jar_expiries[last]
                        self._jar_paths[i] = self._jar_paths[last]
                        self._jar_secure[i] = self._jar_secure[last]
                        self._jar_host_only[i] = self._jar_host_only[last]
                        self._jar_samesite[i] = self._jar_samesite[last]
                        self._jar_httponly[i] = self._jar_httponly[last]
                    _ = self._jar_domains.pop()
                    _ = self._jar_names.pop()
                    _ = self._jar_values.pop()
                    _ = self._jar_expiries.pop()
                    _ = self._jar_paths.pop()
                    _ = self._jar_secure.pop()
                    _ = self._jar_host_only.pop()
                    _ = self._jar_samesite.pop()
                    _ = self._jar_httponly.pop()
                    break
            return  # don't store a new entry

        # Purge expired cookies before inserting (S11)
        var now_purge = _unix_time_secs()
        var pi = 0
        while pi < len(self._jar_names):
            var exp = self._jar_expiries[pi]
            if exp > 0 and now_purge > exp:
                var last = len(self._jar_names) - 1
                if pi != last:
                    self._jar_domains[pi] = self._jar_domains[last]
                    self._jar_names[pi] = self._jar_names[last]
                    self._jar_values[pi] = self._jar_values[last]
                    self._jar_expiries[pi] = self._jar_expiries[last]
                    self._jar_paths[pi] = self._jar_paths[last]
                    self._jar_secure[pi] = self._jar_secure[last]
                    self._jar_host_only[pi] = self._jar_host_only[last]
                    self._jar_samesite[pi] = self._jar_samesite[last]
                    self._jar_httponly[pi] = self._jar_httponly[last]
                _ = self._jar_domains.pop()
                _ = self._jar_names.pop()
                _ = self._jar_values.pop()
                _ = self._jar_expiries.pop()
                _ = self._jar_paths.pop()
                _ = self._jar_secure.pop()
                _ = self._jar_host_only.pop()
                _ = self._jar_samesite.pop()
                _ = self._jar_httponly.pop()
                # don't increment pi — the slot now holds what was the last element
            else:
                pi += 1

        # Update if name already exists for this domain, else append
        for i in range(len(self._jar_names)):
            if (
                self._jar_domains[i] == cookie_domain
                and self._jar_names[i] == name
                and self._jar_paths[i] == cookie_path
            ):
                self._jar_values[i] = value
                self._jar_expiries[i] = expiry
                self._jar_paths[i] = cookie_path
                self._jar_secure[i] = secure
                self._jar_host_only[i] = host_only
                self._jar_samesite[i] = samesite
                self._jar_httponly[i] = httponly
                return
        if len(self._jar_names) >= 3000:
            return  # shortcut: new cookies are dropped once the jar is full, no eviction
        self._jar_domains.append(cookie_domain)
        self._jar_names.append(name)
        self._jar_values.append(value)
        self._jar_expiries.append(expiry)
        self._jar_paths.append(cookie_path)
        self._jar_secure.append(secure)
        self._jar_host_only.append(host_only)
        self._jar_samesite.append(samesite)
        self._jar_httponly.append(httponly)

    def _jar_cookie_for(self, host: String, req_path: String, is_https: Bool) -> String:
        """Build Cookie header value from jar entries matching host, path, and scheme.

        Filters by:
          - expiry: skips expired cookies (expiry > 0 and now > expiry)
          - path: req_path must be under the cookie's Path
          - secure: Secure cookies not sent over HTTP
          - domain: exact match (host_only) or suffix match
        """
        var hn = _norm_host(host)
        var now = _unix_time_secs()
        var result = List[UInt8](capacity=64)
        var first = True
        for i in range(len(self._jar_names)):
            var exp = self._jar_expiries[i]
            if exp > 0 and now > exp:
                continue  # expired
            if self._jar_secure[i] and not is_https:
                continue  # Secure cookie not sent over HTTP
            if not _path_matches(req_path, self._jar_paths[i]):
                continue  # path doesn't match
            if not _domain_matches(hn, self._jar_domains[i], self._jar_host_only[i]):
                continue  # domain doesn't match
            if self._jar_samesite[i] == "None" and not is_https:
                continue  # SameSite=None requires Secure (HTTPS)
            if not first:
                result.append(UInt8(59))  # ';'
                result.append(UInt8(32))  # ' '
            first = False
            _append_str(result, self._jar_names[i])
            result.append(UInt8(61))  # '='
            _append_str(result, self._jar_values[i])
        if len(result) == 0:
            return String("")
        return String(unsafe_from_utf8=result)


# ============================================================================
# StreamResponse — Incremental Body Reading
# ============================================================================


struct StreamResponse(Movable):
    """HTTP response for streaming / incremental body reading.

    Holds the socket after headers are parsed. Call read_chunk() repeatedly
    until it returns an empty list, then close() to release the connection.

    Unlike HttpResponse this struct is Movable only (socket ownership).
    """

    var status_code: Int
    var status_text: String
    var headers: HttpHeaders
    var url: String
    var ok: Bool
    var _leftover: List[UInt8]  # body bytes already recv'd with the headers
    var _leftover_pos: Int
    var _content_length: Int  # -1 = unknown length, read until EOF
    var _body_read: Int       # total body bytes returned via read_chunk so far
    var _is_tls: Bool
    var _done: Bool
    var _http_sock: TcpSocket
    var _tls_sock: TlsSocket

    def __init__(out self):
        self.status_code = 0
        self.status_text = String("")
        self.headers = HttpHeaders()
        self.url = String("")
        self.ok = False
        self._leftover = List[UInt8]()
        self._leftover_pos = 0
        self._content_length = -1
        self._body_read = 0
        self._is_tls = False
        self._done = True  # default to done until properly initialized
        self._http_sock = TcpSocket()
        self._tls_sock = TlsSocket(0)

    def __init__(out self, *, deinit move: Self):
        self.status_code = move.status_code
        self.status_text = move.status_text^
        self.headers = move.headers^
        self.url = move.url^
        self.ok = move.ok
        self._leftover = move._leftover^
        self._leftover_pos = move._leftover_pos
        self._content_length = move._content_length
        self._body_read = move._body_read
        self._is_tls = move._is_tls
        self._done = move._done
        self._http_sock = move._http_sock^
        self._tls_sock = move._tls_sock^

    def read_chunk(mut self, size: Int = 8192) raises -> List[UInt8]:
        """Read up to size bytes of the response body.

        Returns an empty list when the body is fully consumed.
        """
        if self._done:
            return List[UInt8]()

        var result = List[UInt8](capacity=size)

        # Drain leftover bytes from initial header recv first
        var leftover_avail = len(self._leftover) - self._leftover_pos
        if self._content_length >= 0:  # bytes past the announced length are not body
            leftover_avail = min(leftover_avail, self._content_length - self._body_read)
        if leftover_avail > 0:
            var take_n = min(size, leftover_avail)
            result.extend(
                Span(self._leftover)[self._leftover_pos : self._leftover_pos + take_n]
            )
            self._leftover_pos += take_n

        # Fetch more from the socket if we still need bytes
        var got = len(result)
        if got < size and not self._done:
            var need = size - got
            # Cap by remaining Content-Length
            if self._content_length >= 0:
                var remaining_cl = self._content_length - self._body_read - got
                if remaining_cl <= 0:
                    self._done = True
                    need = 0
                else:
                    need = min(need, remaining_cl)
            if need > 0:
                var chunk: List[UInt8]
                try:
                    if self._is_tls:
                        chunk = self._tls_sock.recv(need)
                    else:
                        chunk = self._http_sock.recv_bytes(need)
                except e:
                    self._done = True
                    # A read error before the announced length is a truncated
                    # body (or a timeout), not the end of the stream.
                    if self._content_length >= 0 or String(e).startswith(ERR_TIMEOUT):
                        raise e^
                    chunk = List[UInt8]()
                if len(chunk) == 0:
                    self._done = True
                    if self._content_length >= 0 and self._body_read + len(result) < self._content_length:
                        raise _err_connection("stream: connection closed before body complete")
                else:
                    result.extend(Span(chunk))

        self._body_read += len(result)
        if len(result) == 0:
            self._done = True
        elif self._content_length >= 0 and self._body_read >= self._content_length:
            self._done = True
        return result^

    def read_all(mut self) raises -> String:
        """Read and return the entire remaining response body as a String."""
        var buf = List[UInt8]()
        while True:
            var chunk = self.read_chunk(65536)
            if len(chunk) == 0:
                break
            buf.extend(Span(chunk))
        return String(unsafe_from_utf8=buf)

    def close(mut self) raises:
        """Close the underlying socket and mark the stream as done."""
        self._done = True
        if self._is_tls:
            try:
                self._tls_sock.close()
            except:
                pass
        else:
            self._http_sock.close()


# ============================================================================
# Module-Level Convenience Functions (Phase 6.1)
# ============================================================================


def http_get(url: String) raises -> HttpResponse:
    """One-shot HTTP GET with a default client."""
    var client = HttpClient()
    return client.get(url)


def http_post(url: String, body: String) raises -> HttpResponse:
    """One-shot HTTP POST with a default client."""
    var client = HttpClient()
    return client.post(url, body)


def http_put(url: String, body: String) raises -> HttpResponse:
    """One-shot HTTP PUT with a default client."""
    var client = HttpClient()
    return client.put(url, body)


def http_delete(url: String) raises -> HttpResponse:
    """One-shot HTTP DELETE with a default client."""
    var client = HttpClient()
    return client.delete(url)


def http_patch(url: String, body: String) raises -> HttpResponse:
    """One-shot HTTP PATCH with a default client."""
    var client = HttpClient()
    return client.patch(url, body)


# ============================================================================
# Keep-Alive Recv Helpers
# ============================================================================


def _buf_leftover(buf: List[UInt8], start: Int) -> List[UInt8]:
    """Return a copy of buf[start..] (bytes after header end)."""
    var n = len(buf)
    if start >= n:
        return List[UInt8]()
    var result = List[UInt8](capacity=n - start)
    result.extend(Span(buf)[start:n])
    return result^


def _buf_to_string(buf: List[UInt8], header_end: Int) -> String:
    """Build a String from buf[0..header_end] — used to pass headers-only to _parse_response."""
    var copy_buf = List[UInt8](capacity=header_end)
    copy_buf.extend(Span(buf)[0:header_end])
    return String(unsafe_from_utf8=copy_buf)


def _no_body() -> Span[Byte, ImmutAnyOrigin]:
    """An empty request body (GET, HEAD, OPTIONS, bodiless DELETE)."""
    return Span[Byte, ImmutAnyOrigin]()


def _list_append(mut out: List[UInt8], src: List[UInt8]):
    """Append src bytes to out (one memcpy, not a loop of appends: this
    carries every response body)."""
    out.extend(Span(src))


def _buf_find_crlf_crlf(buf: List[UInt8]) -> Int:
    """Find \\r\\n\\r\\n in a List[UInt8]. Returns index of \\r or -1."""
    var n = len(buf)
    for i in range(n - 3):
        if buf[i] == 13 and buf[i + 1] == 10 and buf[i + 2] == 13 and buf[i + 3] == 10:
            return i
    return -1


def _buf_find_crlf(buf: List[UInt8], start: Int) -> Int:
    """Find \\r\\n in List[UInt8] starting at start. Returns index of \\r or -1."""
    var n = len(buf)
    for i in range(start, n - 1):
        if buf[i] == 13 and buf[i + 1] == 10:
            return i
    return -1


def _buf_parse_hex(buf: List[UInt8], start: Int, end: Int) -> Int:
    """Parse the hex chunk size in buf[start..end): hex digits, then ';' (chunk
    extension), SP/HT, or the end. Returns -1 for no digits, a character that is
    not hex, or a value above 256 MB (the same cap as _hex_to_int)."""
    var result = 0
    var digits = 0
    for i in range(start, end):
        var c = buf[i]
        var d: Int
        if c >= 48 and c <= 57:  # 0-9
            d = Int(c - 48)
        elif c >= 97 and c <= 102:  # a-f
            d = Int(c - 97) + 10
        elif c >= 65 and c <= 70:  # A-F
            d = Int(c - 65) + 10
        elif c == 59 or c == 32 or c == 9:  # ';' or whitespace: extension follows
            break
        else:
            return -1
        digits += 1
        result = result * 16 + d
        if result > 268435456:
            return -1
    if digits == 0:
        return -1
    return result


def _buf_chunked_complete(buf: List[UInt8], mut pos: Int) raises -> Bool:
    """Check if buf[pos..] contains a complete chunked body.

    Parses chunk boundaries until terminal 0-size chunk is found and confirmed.
    `pos` is the caller's resume point: it advances only past whole chunks, so
    each recv scans the new bytes (a rescan from the body start was quadratic).
    """
    while True:
        # Need at least "0\r\n" (3 bytes)
        if pos >= len(buf) - 2:
            return False
        # Find end of chunk-size line
        var crlf = _buf_find_crlf(buf, pos)
        if crlf < 0:
            return False  # incomplete line
        var chunk_size = _buf_parse_hex(buf, pos, crlf)
        if chunk_size < 0:
            raise _err_chunked("invalid or oversized chunk size")
        var p = crlf + 2  # skip \r\n after size
        if chunk_size == 0:
            # Terminal chunk: a trailer section (zero or more header lines),
            # then an empty line. Anything less leaves bytes on the connection.
            while True:
                var e = _buf_find_crlf(buf, p)
                if e < 0:
                    return False
                if e == p:
                    return True
                p = e + 2
        # Need chunk_size data bytes + trailing \r\n
        if p + chunk_size + 2 > len(buf):
            return False
        pos = p + chunk_size + 2  # skip data + \r\n


def _buf_status_code(buf: List[UInt8]) -> Int:
    """The status code of the response at the start of buf ("HTTP/1.1 204 ..."),
    or 0 if the status line is malformed (the parser reports that later)."""
    if len(buf) < 12 or buf[8] != 32:
        return 0
    var code = 0
    for i in range(9, 12):
        var c = buf[i]
        if c < 48 or c > 57:
            return 0
        code = code * 10 + Int(c - 48)
    return code


def _lc(b: UInt8) -> UInt8:
    """Convert a byte to lowercase (ASCII A-Z only)."""
    if b >= 65 and b <= 90:
        return b + 32
    return b


comptime FRAME_LENGTH = 0  # the body is exactly `length` bytes
comptime FRAME_CHUNKED = 1  # chunked transfer coding
comptime FRAME_UNTIL_CLOSE = 2  # no usable framing header: the body ends when the server closes

# A Content-Length at or above this is rejected (100 PB: no body is that large),
# which also keeps digit accumulation from overflowing Int.
comptime _MAX_FRAME_LENGTH = 100000000000000000


struct _Framing(Copyable, Movable):
    """Where a response body ends, decided once from the header block."""

    var kind: Int
    var length: Int  # body bytes when kind == FRAME_LENGTH
    var conflict: Bool  # Content-Length and Transfer-Encoding were both sent

    def __init__(out self, kind: Int, length: Int, conflict: Bool):
        self.kind = kind
        self.length = length
        self.conflict = conflict

    def __init__(out self, *, copy: Self):
        self.kind = copy.kind
        self.length = copy.length
        self.conflict = copy.conflict


def _is_ows(b: UInt8) -> Bool:
    return b == 32 or b == 9


def _name_is(buf: List[UInt8], start: Int, end: Int, lower: String) -> Bool:
    """Whether buf[start..end) equals `lower` (given in lower case), ignoring ASCII case."""
    var n = lower.byte_length()
    if end - start != n:
        return False
    var l = lower.as_bytes()
    for i in range(n):
        if _lc(buf[start + i]) != l[i]:
            return False
    return True


def _frame_from_headers(buf: List[UInt8], header_end: Int) raises -> _Framing:
    """Decide where the body ends from buf[0..header_end] (RFC 9112 6.3).

    The one place that reads Content-Length and Transfer-Encoding: the receive
    loops and _parse_response both use it, so they cannot disagree. Only a
    header *name* counts (the line starts with it), so a value that contains
    the text is ignored. Ambiguous framing raises ParseError:
      - Content-Length: a comma list of digits, all values equal; anything else
      - whitespace before the colon of Content-Length / Transfer-Encoding
      - a line continuation inside either of them
      - a transfer coding other than chunked / identity, or chunked not last
    Transfer-Encoding wins over Content-Length; `conflict` then tells the
    caller not to reuse the connection.
    """
    var have_cl = False
    var cl = 0
    var te_chunked = False
    var prev = String("")  # framing header that the previous line belonged to

    var pos = _buf_find_crlf(buf, 0)  # skip the status line
    if pos < 0 or pos > header_end:
        pos = header_end
    else:
        pos += 2
    while pos < header_end:
        var e = _buf_find_crlf(buf, pos)
        if e < 0 or e > header_end:
            e = header_end
        var ls = pos
        pos = e + 2
        if e == ls:
            continue
        if _is_ows(buf[ls]):
            if prev.byte_length() > 0:
                raise _err_parse("line continuation inside a " + prev + " header")
            continue
        var colon = -1
        for i in range(ls, e):
            if buf[i] == 58:
                colon = i
                break
        prev = String("")
        if colon < 0:
            continue
        var nend = colon
        while nend > ls and _is_ows(buf[nend - 1]):
            nend -= 1
        var is_cl = _name_is(buf, ls, nend, "content-length")
        var is_te = _name_is(buf, ls, nend, "transfer-encoding")
        if not (is_cl or is_te):
            continue
        prev = String("Content-Length") if is_cl else String("Transfer-Encoding")
        if nend < colon:
            raise _err_parse("whitespace before the colon in " + prev + " header")

        # The value is a comma-separated list; look at each element.
        var t = colon + 1
        while True:
            var u = t
            while u < e and buf[u] != 44:
                u += 1
            var a = t
            var b = u
            while a < b and _is_ows(buf[a]):
                a += 1
            while b > a and _is_ows(buf[b - 1]):
                b -= 1
            if is_cl:
                if a == b:
                    raise _err_parse("invalid Content-Length: empty value")
                var v = 0
                for i in range(a, b):
                    var c = buf[i]
                    if c < 48 or c > 57:
                        raise _err_parse("invalid Content-Length: not a number")
                    v = v * 10 + Int(c - 48)
                    if v >= _MAX_FRAME_LENGTH:
                        raise _err_parse("invalid Content-Length: too large")
                if have_cl and v != cl:
                    raise _err_parse("conflicting Content-Length values")
                cl = v
                have_cl = True
            elif a < b:
                if te_chunked:
                    raise _err_parse("Transfer-Encoding: chunked is not the final coding")
                if _name_is(buf, a, b, "chunked"):
                    te_chunked = True
                elif not _name_is(buf, a, b, "identity"):
                    raise _err_parse("unsupported Transfer-Encoding coding")
            if u >= e:
                break
            t = u + 1

    # identity (or an empty list) is "no coding": Content-Length still applies.
    if te_chunked:
        return _Framing(FRAME_CHUNKED, 0, have_cl)
    if have_cl:
        return _Framing(FRAME_LENGTH, cl, False)
    return _Framing(FRAME_UNTIL_CLOSE, 0, False)


struct _H1Conn(Movable):
    """One HTTP/1.1 connection of a request_many batch: the socket, the request
    it is serving and the response bytes read so far."""

    var tls: TlsSocket
    var tcp: TcpSocket
    var is_tls: Bool
    var req: Int  # position in the batch of the request in flight, -1 when idle
    var buf: List[UInt8]
    var need: Int  # total length of the response once its headers are in, else -1
    var progress_ns: Int  # when bytes last arrived (or the request went out)
    var reused: Bool  # taken from the pool: a failure before any byte may be a stale connection
    var dead: Bool
    var skip_body: Bool
    var key: String  # host:port, for the idle list
    var idle_since: Int64

    def __init__(out self, is_tls: Bool):
        self.tls = TlsSocket(0)
        self.tcp = TcpSocket()
        self.is_tls = is_tls
        self.req = -1
        self.buf = List[UInt8]()
        self.need = -1
        self.progress_ns = 0
        self.reused = False
        self.dead = False
        self.skip_body = False
        self.key = String("")
        self.idle_since = Int64(0)

    def __init__(out self, *, deinit move: Self):
        self.tls = move.tls^
        self.tcp = move.tcp^
        self.is_tls = move.is_tls
        self.req = move.req
        self.buf = move.buf^
        self.need = move.need
        self.progress_ns = move.progress_ns
        self.reused = move.reused
        self.dead = move.dead
        self.skip_body = move.skip_body
        self.key = move.key^
        self.idle_since = move.idle_since

    def fd(self) -> Int32:
        return self.tls.fd() if self.is_tls else self.tcp.fd

    def close(mut self):
        if self.dead:
            return
        self.dead = True
        try:
            if self.is_tls:
                self.tls.close()
            else:
                self.tcp.close()
        except:
            pass


def _h1_scan(mut buf: List[UInt8], skip_body: Bool, max_header: Int, max_body: Int) raises -> Int:
    """Where the response in `buf` ends, for a batch that reads several
    connections without blocking. Same rules as _recv_http_response: an interim
    1xx response is dropped, HEAD, 204 and 304 end at the header block, and
    _frame_from_headers decides the rest.

    Returns the total length the response will have (compare it with len(buf)),
    -1 while the header block is incomplete, or -2 when the body is framed by
    chunked coding or the connection closing, which the batch leaves to
    request(). Raises on the size limits and on ambiguous framing (ParseError).
    """
    while True:
        var header_end = _buf_find_crlf_crlf(buf)
        if header_end < 0:
            if len(buf) > max_header:
                raise _err_connection("response headers exceed size limit")
            return -1
        if header_end + 4 > max_header:
            raise _err_connection("response headers exceed size limit")
        var status = _buf_status_code(buf)
        if status >= 100 and status < 200 and status != 101:
            buf = _buf_leftover(buf, header_end + 4)
            continue
        if skip_body or status == 204 or status == 304:
            return header_end + 4
        var fr = _frame_from_headers(buf, header_end)
        if fr.kind == FRAME_LENGTH:
            if fr.length > max_body:
                raise _err_connection("Content-Length exceeds response size limit")
            return header_end + 4 + fr.length
        return -2


def _connection_reusable(raw: List[UInt8]) -> Bool:
    """Whether the connection that carried `raw` (one response) can serve another
    request. Not when the framing was ambiguous (Content-Length and
    Transfer-Encoding both sent) or the server sent bytes past the end of a
    Content-Length body: they would be read as the next response."""
    var he = _buf_find_crlf_crlf(raw)
    if he < 0:
        return False
    try:
        var fr = _frame_from_headers(raw, he)
        if fr.conflict:
            return False
        return fr.kind != FRAME_LENGTH or len(raw) <= he + 4 + fr.length
    except:
        return False


def _str_contains(haystack: String, needle: String) -> Bool:
    """Check if haystack string contains needle (simple byte scan)."""
    var h = haystack.as_bytes()
    var n = needle.as_bytes()
    var h_len = len(h)
    var n_len = len(n)
    if n_len > h_len:
        return False
    for i in range(h_len - n_len + 1):
        var ok = True
        for j in range(n_len):
            if h[i + j] != n[j]:
                ok = False
                break
        if ok:
            return True
    return False


def _recv_tls_keepalive(
    mut sock: TlsSocket, skip_body: Bool, lim: _Limits
) raises -> List[UInt8]:
    """Read exactly one complete HTTP response from a TLS keep-alive connection.

    Phase 1: accumulate data until \\r\\n\\r\\n (end of headers) is found.
    Phase 2: determine body transfer mode and read exactly the right amount:
      - Content-Length: N  → read exactly N body bytes
      - Transfer-Encoding: chunked → read until terminal 0-chunk
      - Neither → read until connection closes (graceful fallback)

    Args:
        skip_body: If True, stop after headers (used for HEAD responses).
        lim: Header/body size caps and the optional total deadline.
    """
    var out = _recv_tls_response(sock, skip_body, lim)
    if lim.deadline_ns != 0:
        # The socket goes back to the pool: undo the deadline-shrunk timeout.
        sock.set_timeout_ms(lim.timeout_ms)
    return out^


def _recv_tls_response(
    mut sock: TlsSocket, skip_body: Bool, lim: _Limits
) raises -> List[UInt8]:
    var buf = List[UInt8]()

    # Phase 1: read until headers complete. An interim 1xx response (100
    # Continue, 103 Early Hints) has no body and precedes the real one: drop
    # it and read on.
    var header_end = -1
    var status = 0
    while True:
        while header_end < 0:
            _arm_tls(sock, lim)
            var chunk = sock.recv(4096)
            if len(chunk) == 0:
                raise _err_connection("connection closed before response headers")
            _list_append(buf, chunk)
            header_end = _buf_find_crlf_crlf(buf)
            if (header_end < 0 and len(buf) > lim.max_header) or header_end + 4 > lim.max_header:
                raise _err_connection("response headers exceed size limit")
        status = _buf_status_code(buf)
        if status < 100 or status >= 200 or status == 101:
            break
        buf = _buf_leftover(buf, header_end + 4)
        header_end = _buf_find_crlf_crlf(buf)

    # HEAD, 204 and 304 responses never have a body (RFC 9112 §6.3): return
    # the headers only. Reading on would wait for a body that never comes
    # and, on a keep-alive connection, hang until the read timeout.
    if skip_body or status == 204 or status == 304:
        var headers_only = List[UInt8](capacity=header_end + 4)
        headers_only.extend(Span(buf)[0 : header_end + 4])
        return headers_only^

    # Phase 2: read body based on transfer mode
    var body_start = header_end + 4
    var fr = _frame_from_headers(buf, header_end)
    if fr.kind == FRAME_LENGTH:
        var cl = fr.length
        if cl > lim.max_body:
            raise _err_connection("Content-Length exceeds response size limit")
        # Pre-allocate to avoid reallocs for known body size (Phase 5.1)
        buf.reserve(body_start + cl)
        var have = len(buf) - body_start
        if cl > have:
            if lim.deadline_ns == 0:
                var more = sock.recv_exact(cl - have)
                _list_append(buf, more)
            else:
                # recv_exact would block past the deadline: read in pieces.
                while len(buf) - body_start < cl:
                    _arm_tls(sock, lim)
                    var piece = len(buf) - body_start
                    var chunk = sock.recv(min(cl - piece, 65536))
                    if len(chunk) == 0:
                        raise _err_connection("connection closed before body complete")
                    _list_append(buf, chunk)
        return buf^
    elif fr.kind == FRAME_CHUNKED:
        var scan = body_start
        while not _buf_chunked_complete(buf, scan):
            try:
                _arm_tls(sock, lim)
                var chunk = sock.recv(4096)
                if len(chunk) == 0:
                    break
                _list_append(buf, chunk)
            except e:
                var es = String(e)
                if es.startswith(ERR_TIMEOUT):
                    raise e^
                if _str_contains(es, "close_notify") or _str_contains(
                    es, "connection closed"
                ):
                    break
                raise _err_connection(es)
            if len(buf) - body_start > lim.max_body:
                raise _err_connection("chunked body exceeds response size limit")
        if not _buf_chunked_complete(buf, scan):
            raise _err_chunked("chunked body truncated: connection closed before the final chunk")
        return buf^
    else:
        # No Content-Length or chunked — read until connection closes
        while True:
            try:
                _arm_tls(sock, lim)
                var chunk = sock.recv(4096)
                if len(chunk) == 0:
                    break
                _list_append(buf, chunk)
            except e:
                var es = String(e)
                if es.startswith(ERR_TIMEOUT):
                    raise e^
                if _str_contains(es, "close_notify") or _str_contains(
                    es, "connection closed"
                ):
                    break
                raise _err_connection(es)
            if len(buf) - body_start > lim.max_body:
                raise _err_connection("response body exceeds size limit")
        return buf^


def _recv_http_keepalive(
    mut sock: TcpSocket, skip_body: Bool, lim: _Limits
) raises -> List[UInt8]:
    """Read exactly one complete HTTP response from a TCP keep-alive connection
    (see _recv_http_response); restores the pooled socket's normal timeout."""
    var out = _recv_http_response(sock, skip_body, lim)
    if lim.deadline_ns != 0:
        set_socket_timeout_ms(sock.fd, lim.timeout_ms)
    return out^


def _recv_http_response(
    mut sock: TcpSocket, skip_body: Bool, lim: _Limits
) raises -> List[UInt8]:
    """Read exactly one complete HTTP response from a TCP keep-alive connection.

    Same phase logic as _recv_tls_keepalive but uses TcpSocket primitives.

    Args:
        skip_body: If True, stop after headers (used for HEAD responses).
        lim: Header/body size caps and the optional total deadline.
    """
    var buf = List[UInt8]()

    # Phase 1: read until headers complete. An interim 1xx response (100
    # Continue, 103 Early Hints) has no body and precedes the real one: drop
    # it and read on.
    var header_end = -1
    var status = 0
    while True:
        while header_end < 0:
            _arm_tcp(sock, lim)
            var chunk = sock.recv_bytes(4096)
            if len(chunk) == 0:
                raise _err_connection("connection closed before response headers")
            _list_append(buf, chunk)
            header_end = _buf_find_crlf_crlf(buf)
            if (header_end < 0 and len(buf) > lim.max_header) or header_end + 4 > lim.max_header:
                raise _err_connection("response headers exceed size limit")
        status = _buf_status_code(buf)
        if status < 100 or status >= 200 or status == 101:
            break
        buf = _buf_leftover(buf, header_end + 4)
        header_end = _buf_find_crlf_crlf(buf)

    # HEAD, 204 and 304 responses never have a body (RFC 9112 §6.3): return
    # the headers only. Reading on would wait for a body that never comes
    # and, on a keep-alive connection, hang until the read timeout.
    if skip_body or status == 204 or status == 304:
        var headers_only = List[UInt8](capacity=header_end + 4)
        headers_only.extend(Span(buf)[0 : header_end + 4])
        return headers_only^

    # Phase 2: read body based on transfer mode
    var body_start = header_end + 4
    var fr = _frame_from_headers(buf, header_end)
    if fr.kind == FRAME_LENGTH:
        var cl = fr.length
        if cl > lim.max_body:
            raise _err_connection("Content-Length exceeds response size limit")
        # Pre-allocate to avoid reallocs for known body size (Phase 5.1)
        buf.reserve(body_start + cl)
        var have = len(buf) - body_start
        if cl > have:
            if lim.deadline_ns == 0:
                var more = sock.recv_bytes_exact(cl - have)
                _list_append(buf, more)
            else:
                while len(buf) - body_start < cl:
                    _arm_tcp(sock, lim)
                    var piece = len(buf) - body_start
                    var chunk = sock.recv_bytes(min(cl - piece, 65536))
                    if len(chunk) == 0:
                        raise _err_connection("connection closed before body complete")
                    _list_append(buf, chunk)
        return buf^
    elif fr.kind == FRAME_CHUNKED:
        var scan = body_start
        while not _buf_chunked_complete(buf, scan):
            _arm_tcp(sock, lim)
            var chunk = sock.recv_bytes(4096)
            if len(chunk) == 0:
                break
            _list_append(buf, chunk)
            if len(buf) - body_start > lim.max_body:
                raise _err_connection("chunked body exceeds response size limit")
        if not _buf_chunked_complete(buf, scan):
            raise _err_chunked("chunked body truncated: connection closed before the final chunk")
        return buf^
    else:
        # No Content-Length or chunked — read until connection closes
        while True:
            _arm_tcp(sock, lim)
            var chunk = sock.recv_bytes(4096)
            if len(chunk) == 0:
                break
            _list_append(buf, chunk)
            if len(buf) - body_start > lim.max_body:
                raise _err_connection("response body exceeds size limit")
        return buf^


def _is_fatal_reuse_error(msg: String) -> Bool:
    """A pooled-connection failure that a fresh connection cannot fix: the
    deadline passed or the response broke a size limit."""
    return msg.startswith(ERR_TIMEOUT) or _str_contains(msg, "size limit")


def _is_idempotent(method: String) -> Bool:
    return (
        method == "GET" or method == "HEAD" or method == "OPTIONS"
        or method == "PUT" or method == "DELETE" or method == "TRACE"
    )


def _is_safe_method(method: String) -> Bool:
    """Methods request_many may multiplex: re-sending one after a failure or a
    redirect cannot repeat a side effect."""
    return method == "GET" or method == "HEAD" or method == "OPTIONS"


def _is_retryable_status(status: Int) -> Bool:
    return status == 429 or status == 502 or status == 503 or status == 504


def _is_transient(msg: String) -> Bool:
    """Whether a failure is a network hiccup worth retrying. Certificate and
    validation errors, size-limit violations and the deadline itself are not."""
    if msg.startswith(ERR_TIMEOUT) or _str_contains(msg, "size limit"):
        return False
    if msg.startswith(ERR_CONNECTION):
        return True
    return (
        _str_contains(msg, "timed out")
        or _str_contains(msg, "connection reset")
        or _str_contains(msg, "connection closed")
        or _str_contains(msg, "tcp: cannot connect")
        or _str_contains(msg, "truncated")
    ) and not _str_contains(msg, "private")


def _retry_after_ms(value: String) -> Int:
    """Retry-After as delta-seconds in ms, clamped to 60 s; -1 when absent or
    not a plain number (HTTP-date form falls back to the backoff schedule)."""
    var b = value.as_bytes()
    if len(b) == 0 or len(b) > 6:
        return -1
    var n = 0
    for i in range(len(b)):
        var c = Int(b[i])
        if c < 48 or c > 57:
            return -1
        n = n * 10 + (c - 48)
    return min(n, 60) * 1000


def _backoff_ms(base_ms: Int, attempt: Int) -> Int:
    """base * 2^attempt capped at 30 s, jittered to [50%, 100%] so clients
    that failed together do not retry together."""
    var d = base_ms
    for _ in range(attempt):
        d *= 2
        if d >= 30_000:
            d = 30_000
            break
    if d > 30_000:
        d = 30_000
    var j: Int
    try:
        var r = csprng_bytes(2)
        j = (Int(r[0]) << 8) | Int(r[1])
    except:
        j = 0xFFFF
    return d // 2 + (d // 2) * j // 0xFFFF


# ============================================================================
# Input Validation
# ============================================================================


def _redirect_headers(headers: HttpHeaders, base: Url, target: Url) -> HttpHeaders:
    """Headers for a redirect hop: credentials survive only within one origin."""
    if base.scheme == target.scheme and base.host == target.host and base.port == target.port:
        return headers.copy()
    var out = HttpHeaders()
    for i in range(len(headers)):
        var k = headers._keys[i]
        if not (
            _eq_ignore_case(k, "Authorization")
            or _eq_ignore_case(k, "Cookie")
            or _eq_ignore_case(k, "Proxy-Authorization")
        ):
            out.add(k, headers._values[i])
    return out^


def _without_body_headers(var headers: HttpHeaders) -> HttpHeaders:
    """Headers of a hop that dropped the request body: the ones that described it go too."""
    var out = HttpHeaders()
    for i in range(len(headers)):
        var k = headers._keys[i]
        if not (
            _eq_ignore_case(k, "Content-Type")
            or _eq_ignore_case(k, "Content-Length")
            or _eq_ignore_case(k, "Content-Encoding")
            or _eq_ignore_case(k, "Transfer-Encoding")
        ):
            out.add(k, headers._values[i])
    return out^


def _validate_method(method: String) raises:
    """Validate HTTP method contains only uppercase ASCII letters (A-Z)."""
    if method.byte_length() == 0:
        raise _err_validation("HTTP method must not be empty")
    var bytes = method.as_bytes()
    for i in range(method.byte_length()):
        var b = bytes[i]
        if b < UInt8(ord("A")) or b > UInt8(ord("Z")):
            raise _err_validation("invalid HTTP method: must be uppercase ASCII letters")


def _validate_header_key(key: String) raises:
    """Validate header key contains no control characters or colon."""
    var bytes = key.as_bytes()
    for i in range(key.byte_length()):
        var b = bytes[i]
        if b < 32 or b == 127 or b == 58:  # control chars (incl. CR, LF, NUL), :
            raise _err_validation("invalid header key: contains a control character or colon")


def _validate_header_value(value: String) raises:
    """Validate header value contains no control characters (tab is allowed)."""
    var bytes = value.as_bytes()
    for i in range(value.byte_length()):
        var b = bytes[i]
        if (b < 32 and b != 9) or b == 127:  # incl. CR, LF, NUL
            raise _err_validation("invalid header value: contains a control character")


def _validate_path(path: String) raises:
    """Validate request path contains no CR or LF characters."""
    var bytes = path.as_bytes()
    for i in range(path.byte_length()):
        var b = bytes[i]
        if b < 32 or b == 127:  # control chars, incl. CR, LF, NUL
            raise _err_validation("invalid request path: contains a control character")


# ============================================================================
# Query String / Params Encoding
# ============================================================================


def _is_unreserved(c: UInt8) -> Bool:
    """RFC 3986: unreserved characters don't need percent-encoding."""
    # A-Z, a-z, 0-9, -, _, ., ~
    if c >= UInt8(65) and c <= UInt8(90):   # A-Z
        return True
    if c >= UInt8(97) and c <= UInt8(122):  # a-z
        return True
    if c >= UInt8(48) and c <= UInt8(57):   # 0-9
        return True
    if c == UInt8(45) or c == UInt8(95) or c == UInt8(46) or c == UInt8(126):
        return True  # - _ . ~
    return False


comptime _HEX_CHARS = "0123456789ABCDEF"


def _percent_encode(s: String) -> String:
    """Percent-encode a string per RFC 3986 (for query string values)."""
    var bytes = s.as_bytes()
    var result = List[UInt8](capacity=s.byte_length() * 3)
    var hex = _HEX_CHARS.as_bytes()
    for i in range(len(bytes)):
        var c = bytes[i]
        if _is_unreserved(c):
            result.append(c)
        else:
            result.append(UInt8(37))  # '%'
            result.append(hex[(Int(c) >> 4) & 0xF])
            result.append(hex[Int(c) & 0xF])
    return String(unsafe_from_utf8=result)


def _encode_params(params: Dict[String, String]) raises -> String:
    """Encode a Dict[String, String] as a URL query string (key=value&key2=value2)."""
    var result = List[UInt8](capacity=128)
    var first = True
    for key in params.keys():
        if not first:
            result.append(UInt8(38))  # '&'
        first = False
        var encoded_key = _percent_encode(key)
        try:
            var encoded_val = _percent_encode(params[key])
            _append_str(result, encoded_key)
            result.append(UInt8(61))  # '='
            _append_str(result, encoded_val)
        except:
            pass
    return String(unsafe_from_utf8=result)


def _append_params_to_url(url: String, params: Dict[String, String]) raises -> String:
    """Append encoded params to a URL, merging with existing query string."""
    if len(params) == 0:
        return url
    var query = _encode_params(params)
    if query.byte_length() == 0:
        return url
    # Check if URL already has a query string (contains '?')
    var url_bytes = url.as_bytes()
    var has_query = False
    for i in range(len(url_bytes)):
        if url_bytes[i] == UInt8(63):  # '?'
            has_query = True
            break
    if has_query:
        return url + "&" + query
    else:
        return url + "?" + query


def _encode_cookie_header(cookies: Dict[String, String]) raises -> String:
    """Encode a Dict[String, String] as a Cookie header value (name=value; name2=value2)."""
    var result = List[UInt8](capacity=64)
    var first = True
    for key in cookies.keys():
        if not first:
            result.append(UInt8(59))  # ';'
            result.append(UInt8(32))  # ' '
        first = False
        _append_str(result, key)
        result.append(UInt8(61))  # '='
        try:
            _append_str(result, cookies[key])
        except:
            pass
    return String(unsafe_from_utf8=result)


def _resolve_url(base_url: String, location: String) raises -> String:
    """Resolve a redirect Location against the base URL.

    Handles:
    - Absolute URLs (start with http:// or https://) — returned as-is
    - Root-relative paths (start with /) — prepend scheme+host from base_url
    - Relative paths — prepend scheme+host+directory from base_url
    """
    var loc_bytes = location.as_bytes()
    if len(loc_bytes) == 0:
        return base_url

    # Absolute URL check: starts with "http://" or "https://"
    var is_abs = False
    if location.byte_length() >= 7:
        var h = loc_bytes
        if (
            _lc(h[0]) == UInt8(ord("h"))
            and _lc(h[1]) == UInt8(ord("t"))
            and _lc(h[2]) == UInt8(ord("t"))
            and _lc(h[3]) == UInt8(ord("p"))
        ):
            if h[4] == UInt8(ord(":")) and h[5] == UInt8(ord("/")) and h[6] == UInt8(ord("/")):
                is_abs = True
            elif (
                location.byte_length() >= 8
                and _lc(h[4]) == UInt8(ord("s"))
                and h[5] == UInt8(ord(":"))
                and h[6] == UInt8(ord("/"))
                and h[7] == UInt8(ord("/"))
            ):
                is_abs = True
    if is_abs:
        # parse_url wants a lower-case scheme (RFC 3986: schemes are case-insensitive)
        var abs_buf = List[UInt8](capacity=len(loc_bytes))
        var in_scheme = True
        for k in range(len(loc_bytes)):
            if in_scheme and loc_bytes[k] == UInt8(ord(":")):
                in_scheme = False
            abs_buf.append(_lc(loc_bytes[k]) if in_scheme else loc_bytes[k])
        return String(unsafe_from_utf8=abs_buf)

    # Extract origin (scheme://host[:port]) from base_url
    # Find "://" then find next "/" after that
    var base_bytes = base_url.as_bytes()
    var origin_end = -1
    var scheme_end = 0
    var i = 0
    while i < len(base_bytes) - 2:
        if (
            base_bytes[i] == UInt8(ord(":"))
            and base_bytes[i + 1] == UInt8(ord("/"))
            and base_bytes[i + 2] == UInt8(ord("/"))
        ):
            # Skip "://" then find next "/"
            scheme_end = i
            var j = i + 3
            while j < len(base_bytes):
                if base_bytes[j] == UInt8(ord("/")):
                    origin_end = j
                    break
                j += 1
            if origin_end < 0:
                origin_end = len(base_bytes)
            break
        i += 1

    if origin_end < 0:
        return location

    # Build origin string: base_url[0..origin_end)
    var origin_buf = List[UInt8](capacity=origin_end)
    for k in range(origin_end):
        origin_buf.append(base_bytes[k])
    var origin = String(unsafe_from_utf8=origin_buf)

    # Scheme-relative (//host/path): keep the base scheme, take everything else
    if len(loc_bytes) >= 2 and loc_bytes[0] == UInt8(ord("/")) and loc_bytes[1] == UInt8(ord("/")):
        var scheme_buf = List[UInt8](capacity=scheme_end + 1)
        for k in range(scheme_end + 1):
            scheme_buf.append(base_bytes[k])
        return String(unsafe_from_utf8=scheme_buf) + location

    # Root-relative path (starts with /)
    if loc_bytes[0] == UInt8(ord("/")):
        return origin + location

    # The base's own query and fragment are not part of its path
    var base_end = len(base_bytes)
    for k in range(origin_end, len(base_bytes)):
        if base_bytes[k] == UInt8(ord("?")) or base_bytes[k] == UInt8(ord("#")):
            base_end = k
            break

    # Query only (?x=1): the base path with a new query
    if loc_bytes[0] == UInt8(ord("?")):
        var q_buf = List[UInt8](capacity=base_end)
        for k in range(base_end):
            q_buf.append(base_bytes[k])
        return String(unsafe_from_utf8=q_buf) + location

    # Relative path — strip last component from base_url path
    var base_path_end = base_end
    var j = base_end - 1
    while j >= origin_end:
        if base_bytes[j] == UInt8(ord("/")):
            base_path_end = j + 1
            break
        j -= 1
    if base_end == origin_end:
        return origin + "/" + location  # a base with no path: http://host
    var prefix_buf = List[UInt8](capacity=base_path_end)
    for k in range(base_path_end):
        prefix_buf.append(base_bytes[k])
    return String(unsafe_from_utf8=prefix_buf) + location


# ============================================================================
# Response Parsing
# ============================================================================


def _to_lower(s: String) -> String:
    """Convert string to lowercase (ASCII only)."""
    var s_bytes = s.as_bytes()
    var result = List[UInt8](capacity=s.byte_length())
    for i in range(s.byte_length()):
        var c = s_bytes[i]
        if c >= UInt8(ord("A")) and c <= UInt8(ord("Z")):
            result.append(c + UInt8(32))
        else:
            result.append(c)
    return String(unsafe_from_utf8=result)


def _eq_ignore_case(a: String, b: String) -> Bool:
    """Case-insensitive string comparison. Zero allocations."""
    if a.byte_length() != b.byte_length():
        return False
    var a_bytes = a.as_bytes()
    var b_bytes = b.as_bytes()
    for i in range(a.byte_length()):
        var ca = a_bytes[i]
        var cb = b_bytes[i]
        if ca >= UInt8(ord("A")) and ca <= UInt8(ord("Z")):
            ca = ca + 32
        if cb >= UInt8(ord("A")) and cb <= UInt8(ord("Z")):
            cb = cb + 32
        if ca != cb:
            return False
    return True


def _default_cookie_path(req_path: String) -> String:
    """RFC 6265 5.1.4: the request path up to (not including) its last '/', or "/"."""
    var b = req_path.as_bytes()
    var n = len(b)
    for i in range(n):
        if b[i] == UInt8(63) or b[i] == UInt8(35):  # '?' or '#'
            n = i
            break
    if n == 0 or b[0] != UInt8(47):
        return String("/")
    var last = 0
    for i in range(n):
        if b[i] == UInt8(47):
            last = i
    if last == 0:
        return String("/")
    var buf = List[UInt8](capacity=last)
    for i in range(last):
        buf.append(b[i])
    return String(unsafe_from_utf8=buf)


def _cookie_digits(b: Span[Byte, _], i: Int, end: Int, mut val: Int) -> Int:
    """Count the digits at b[i:end]; val gets the value of the first four."""
    var n = 0
    val = 0
    while i + n < end and b[i + n] >= 48 and b[i + n] <= 57:
        if n < 4:
            val = val * 10 + Int(b[i + n] - 48)
        n += 1
    return n


def _parse_cookie_date(b: Span[Byte, _], start: Int, end: Int) -> Int64:
    """Unix time of a cookie date (RFC 6265 5.1.1), 0 if it cannot be parsed.

    Reads the token forms of RFC 1123 (`Thu, 01 Jan 2099 00:00:00 GMT`), the
    dashed form and asctime alike. A date at or before the epoch returns -1
    (already past), so 0 only ever means "no date".
    """
    var months = "janfebmaraprmayjunjulaugsepoctnovdec".as_bytes()
    var day = -1
    var month = 0
    var year = -1
    var hh = -1
    var mm = 0
    var ss = 0
    var i = start
    while i < end:
        var t_end = i
        while t_end < end:
            var d = b[t_end]
            if not (
                (d >= 48 and d <= 58) or (d >= 65 and d <= 90)
                or (d >= 97 and d <= 122) or d >= 128
            ):
                break
            t_end += 1
        if t_end == i:
            i += 1  # a delimiter
            continue
        var v = 0
        var n = _cookie_digits(b, i, t_end, v)
        if hh < 0 and n >= 1 and n <= 2 and i + n < t_end and b[i + n] == 58:
            var m2 = 0
            var n2 = _cookie_digits(b, i + n + 1, t_end, m2)
            var p = i + n + 1 + n2
            if n2 >= 1 and n2 <= 2 and p < t_end and b[p] == 58:
                var s2 = 0
                var n3 = _cookie_digits(b, p + 1, t_end, s2)
                if n3 >= 1 and n3 <= 2:
                    hh = v
                    mm = m2
                    ss = s2
        elif day < 0 and n >= 1 and n <= 2:
            day = v
        elif month == 0 and n == 0 and t_end - i >= 3:
            for k in range(12):
                if (
                    _lc(b[i]) == months[3 * k]
                    and _lc(b[i + 1]) == months[3 * k + 1]
                    and _lc(b[i + 2]) == months[3 * k + 2]
                ):
                    month = k + 1
                    break
        elif year < 0 and n >= 2 and n <= 4:
            year = v
        i = t_end
    if hh < 0 or day < 1 or day > 31 or month == 0 or year < 0:
        return 0
    if year >= 70 and year <= 99:
        year += 1900
    elif year <= 69:
        year += 2000
    if year < 1601 or hh > 23 or mm > 59 or ss > 59:
        return 0
    # days since 1970-01-01 (Howard Hinnant's days_from_civil; year >= 1601)
    var y = year - 1 if month <= 2 else year
    var era = y // 400
    var yoe = y - era * 400
    var mp = month - 3 if month > 2 else month + 9
    var doy = (153 * mp + 2) // 5 + day - 1
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    var days = Int64(era * 146097 + doe - 719468)
    var t = days * 86400 + Int64(hh * 3600 + mm * 60 + ss)
    if t <= 0:
        return -1
    return t


def _path_matches(req_path: String, cookie_path: String) -> Bool:
    """Return True if req_path is under cookie_path (RFC 6265 §5.1.4).

    cookie_path must be a prefix of req_path AND one of:
      - req_path == cookie_path (exact match)
      - cookie_path ends with '/'
      - next char in req_path is '/'
    """
    var cp_len = cookie_path.byte_length()
    var rp_len = req_path.byte_length()
    if cp_len == 0:
        return True  # empty cookie path matches everything
    var cp_bytes = cookie_path.as_bytes()
    var rp_bytes = req_path.as_bytes()
    if rp_len < cp_len:
        return False
    for i in range(cp_len):
        if rp_bytes[i] != cp_bytes[i]:
            return False
    # req_path starts with cookie_path; check boundary
    if rp_len == cp_len:
        return True
    if cp_bytes[cp_len - 1] == UInt8(47):  # cookie_path ends with '/'
        return True
    if rp_bytes[cp_len] == UInt8(47):  # next char is '/'
        return True
    return False


def _norm_host(h: String) -> String:
    """Cookie host form: lower case, no trailing dot."""
    var l = _to_lower(h)
    if l.byte_length() > 1 and l.as_bytes()[l.byte_length() - 1] == 46:
        return String(l[byte=0 : l.byte_length() - 1])
    return l


def _domain_matches(host: String, cookie_domain: String, host_only: Bool) -> Bool:
    """Return True if host matches cookie_domain (RFC 6265 §5.1.3).

    host_only=True  → exact match only (no Domain attribute was set)
    host_only=False → host == cookie_domain OR host ends with "." + cookie_domain
    """
    if host == cookie_domain:
        return True
    if host_only:
        return False
    # Subdomain match: host ends with "." + cookie_domain
    var suffix = "." + cookie_domain
    var h_len = host.byte_length()
    var s_len = suffix.byte_length()
    if h_len <= s_len:
        return False
    var h_bytes = host.as_bytes()
    var s_bytes = suffix.as_bytes()
    var offset = h_len - s_len
    for i in range(s_len):
        if h_bytes[offset + i] != s_bytes[i]:
            return False
    return True


def _append_str(mut buf: List[UInt8], s: String):
    """Append all bytes of a string to a byte buffer."""
    var s_bytes = s.as_bytes()
    for i in range(s.byte_length()):
        buf.append(s_bytes[i])


def _ptr_to_string(
    data_ptr: Pointer[UInt8, _], start: Int, end: Int
) -> String:
    """Materialize a String from a pointer byte range [start, end).

    This replaces _substring() — takes a pointer instead of String,
    avoiding intermediate String creation during parsing.
    """
    if start < 0 or start >= end:
        return String("")
    var size = end - start
    var result = List[UInt8](capacity=size + 1)
    result.resize(size, 0)
    _ = external_call["memcpy", Int](Int(result.unsafe_ptr()), Int(data_ptr.unsafe_offset(start)), size)
    return String(unsafe_from_utf8=result)


def _find_crlf_crlf(data_ptr: Pointer[UInt8, _], data_len: Int) -> Int:
    """Find \\r\\n\\r\\n (header/body separator) in pointer data.

    Returns the index of the first \\r in the separator, or -1 if not found.
    """
    if data_len < 4:
        return -1
    for i in range(data_len - 3):
        if (
            data_ptr[unsafe_offset=i] == 13
            and data_ptr[unsafe_offset=i + 1] == 10
            and data_ptr[unsafe_offset=i + 2] == 13
            and data_ptr[unsafe_offset=i + 3] == 10
        ):
            return i
    return -1


def _find_crlf(data_ptr: Pointer[UInt8, _], data_len: Int, start: Int) -> Int:
    """Find \\r\\n starting from start in pointer data.

    Returns the index of \\r, or -1 if not found.
    """
    if data_len < 2:
        return -1
    for i in range(start, data_len - 1):
        if data_ptr[unsafe_offset=i] == 13 and data_ptr[unsafe_offset=i + 1] == 10:
            return i
    return -1


def _find_char(
    data_ptr: Pointer[UInt8, _],
    data_len: Int,
    c: UInt8,
    start: Int = 0,
) -> Int:
    """Find first occurrence of byte c in pointer data starting at start."""
    for i in range(start, data_len):
        if data_ptr[unsafe_offset=i] == c:
            return i
    return -1


def _hex_to_int(
    data_ptr: Pointer[UInt8, _], start: Int, end: Int
) raises -> Int:
    """Parse a hex string from pointer range [start, end) to integer.

    Guards against integer overflow with a 256 MB cap and max 16 hex digits.
    """
    var MAX_CHUNK = 268435456  # 256 MB
    if end - start > 16:
        raise _err_chunked("chunk size hex string too long")
    var result = 0
    for i in range(start, end):
        if result > MAX_CHUNK // 16:
            raise _err_chunked("chunk size too large (exceeds 256 MB)")
        var c = data_ptr[unsafe_offset=i]
        result = result * 16
        if c >= UInt8(ord("0")) and c <= UInt8(ord("9")):
            result += Int(c - UInt8(ord("0")))
        elif c >= UInt8(ord("a")) and c <= UInt8(ord("f")):
            result += Int(c - UInt8(ord("a"))) + 10
        elif c >= UInt8(ord("A")) and c <= UInt8(ord("F")):
            result += Int(c - UInt8(ord("A"))) + 10
        else:
            raise _err_chunked(
                "invalid hex character in chunk size: "
                + _ptr_to_string(data_ptr, start, end)
            )
    return result


def _decode_chunked(body: String, max_out: Int = MAX_RESPONSE_BYTES) raises -> String:
    """Decode a chunked transfer-encoded body.

    Format: <hex-size>\\r\\n<data>\\r\\n ... 0\\r\\n\\r\\n

    Uses UnsafePointer for zero-copy parsing — only materializes the
    final decoded body string.
    """
    var result = List[UInt8](capacity=body.byte_length())
    # body is borrowed, so it stays alive while ptr is read. (A local copy
    # whose last use is taking its pointer is freed right after it: that
    # corrupted chunked gzip bodies.)
    var ptr = body.unsafe_ptr()
    var body_len = body.byte_length()
    var pos = 0
    var total_decoded = 0
    while pos < body_len:
        # Find end of chunk size line
        var crlf = _find_crlf(ptr, body_len, pos)
        if crlf < 0:
            break
        # Check for chunk extensions (semicolon) within [pos..crlf)
        var size_end = crlf
        var semi = _find_char(ptr, crlf, UInt8(ord(";")), pos)
        if semi >= 0:
            size_end = semi
        # Parse hex chunk size directly from pointer
        var chunk_size = _hex_to_int(ptr, pos, size_end)
        if chunk_size == 0:
            break  # Final chunk
        # Copy chunk data directly from pointer to result
        var data_start = crlf + 2  # skip \r\n after size
        if data_start + chunk_size > body_len:
            raise _err_chunked(
                "chunked body truncated: expected "
                + String(chunk_size)
                + " bytes, only "
                + String(body_len - data_start)
                + " available"
            )
        total_decoded += chunk_size
        if total_decoded > max_out:
            raise _err_connection("chunked body exceeds response size limit")
        var current_len = len(result)
        result.resize(current_len + chunk_size, 0)
        _ = external_call["memcpy", Int](
            Int(result.unsafe_ptr()) + current_len, Int(ptr.unsafe_offset(data_start)), chunk_size
        )
        pos = data_start + chunk_size + 2  # skip data + trailing \r\n
    return String(unsafe_from_utf8=result)


def _parse_response(raw: String, url: String, max_out: Int = MAX_RESPONSE_BYTES) raises -> HttpResponse:
    """Parse a raw HTTP response string into an HttpResponse.

    Uses UnsafePointer for zero-copy parsing — converts the raw response
    to a pointer once and uses pointer arithmetic throughout. Strings are
    only materialized when storing into response fields.

    Expected format:
        HTTP/1.1 200 OK\\r\\n
        Header: Value\\r\\n
        ...\\r\\n
        \\r\\n
        body...
    """
    var response = HttpResponse()
    response.url = url

    # Convert to pointer once — all parsing uses pointer arithmetic
    var ptr = raw.unsafe_ptr()  # raw is borrowed: alive while ptr is read
    var raw_len = raw.byte_length()

    # Find header/body separator (\r\n\r\n)
    var separator = _find_crlf_crlf(ptr, raw_len)
    if separator < 0:
        raise _err_parse("malformed HTTP response: no header/body separator found")

    # Where the body ends comes from the same function the receive loops use,
    # so the two cannot disagree. Bytes past a Content-Length body are not part
    # of it.
    var head = List[UInt8](capacity=separator)
    for i in range(separator):
        head.append(ptr[unsafe_offset=i])
    var framing = _frame_from_headers(head, separator)

    # Extract body — single String materialization
    var body_start = separator + 4  # skip \r\n\r\n
    var body_end = raw_len
    if framing.kind == FRAME_LENGTH and body_start + framing.length < raw_len:
        body_end = body_start + framing.length
    response.body = _ptr_to_string(ptr, body_start, body_end)

    # Parse status line: find first \r\n within headers [0..separator)
    var first_crlf = _find_crlf(ptr, separator, 0)
    var status_end = first_crlf if first_crlf >= 0 else separator

    # Validate HTTP version prefix
    if status_end < 5 or ptr[unsafe_offset=0] != UInt8(ord("H")) or ptr[unsafe_offset=1] != UInt8(ord(
        "T"
    )) or ptr[unsafe_offset=2] != UInt8(ord("T")) or ptr[unsafe_offset=3] != UInt8(ord("P")) or ptr[unsafe_offset=4] != UInt8(ord("/")):
        raise _err_parse(
            "response is not HTTP: " + _ptr_to_string(ptr, 0, status_end)
        )

    # Parse "HTTP/1.1 200 OK" — find spaces within [0..status_end)
    var sp1 = _find_char(ptr, status_end, UInt8(ord(" ")), 0)
    if sp1 < 0:
        raise _err_parse(
            "malformed status line: " + _ptr_to_string(ptr, 0, status_end)
        )

    # Find second space (after status code)
    var sp2 = _find_char(ptr, status_end, UInt8(ord(" ")), sp1 + 1)
    if sp2 < 0:
        # Some responses may not have a status text
        sp2 = status_end

    # Parse status code directly from pointer bytes
    response.status_code = _parse_status_code(ptr, sp1 + 1, sp2)
    if sp2 < status_end:
        response.status_text = _ptr_to_string(ptr, sp2 + 1, status_end)
    else:
        response.status_text = String("")

    response.ok = response.status_code >= 200 and response.status_code < 300

    # Parse headers — only materialize key/value Strings at add()
    if first_crlf >= 0:
        var pos = first_crlf + 2  # skip past first \r\n
        while pos < separator:
            var line_end = _find_crlf(ptr, separator, pos)
            if line_end < 0:
                line_end = separator

            # Empty line = end of headers
            if line_end == pos:
                break

            # Find colon within line [pos..line_end)
            var colon = _find_char(ptr, line_end, UInt8(ord(":")), pos)
            if colon >= 0:
                var key = _ptr_to_string(ptr, pos, colon)
                var value_start = colon + 1
                # Skip leading spaces
                while value_start < line_end and ptr[unsafe_offset=value_start] == UInt8(ord(
                    " "
                )):
                    value_start += 1
                var val = _ptr_to_string(ptr, value_start, line_end)
                response.headers.add(key, val)

            if line_end >= separator:
                break
            pos = line_end + 2  # skip \r\n

    # Decode chunked body if needed
    if framing.kind == FRAME_CHUNKED:
        response.body = _decode_chunked(response.body, max_out)

    return response^


def _parse_status_code(
    data_ptr: Pointer[UInt8, _], start: Int, end: Int
) raises -> Int:
    """Parse HTTP status code from pointer range [start, end).

    Enforces max 3 digits (valid HTTP status codes are 100-599).
    """
    if end - start > 3:
        raise _err_parse("status code too long (max 3 digits)")
    var result: Int = 0
    for i in range(start, end):
        var c = data_ptr[unsafe_offset=i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            raise _err_parse(
                "invalid status code: " + _ptr_to_string(data_ptr, start, end)
            )
        result = result * 10 + Int(c - UInt8(ord("0")))
    return result


# ============================================================================
# Session — Persistent Default Headers and Auth
# ============================================================================


struct Session(Movable):
    """HTTP session with persistent default headers and optional authentication.

    Default headers and auth are merged into every request. Caller-supplied
    headers override session defaults (last value wins on the server).

    Usage:
        var s = Session(allow_private_ips=True)
        s.set_header("X-API-Key", "abc123")
        s.set_auth(BasicAuth("user", "pass"))
        var r = s.get("http://example.com/api")
    """

    var client: HttpClient
    var default_headers: HttpHeaders
    var _auth_basic: BasicAuth
    var _auth_bearer: BearerAuth
    var _auth_mode: Int  # 0=none, 1=basic, 2=bearer

    def __init__(
        out self,
        allow_private_ips: Bool = False,
        timeout_secs: Int = 30,
        timeout_ms: Int = 0,
    ) raises:
        self.client = HttpClient(
            allow_private_ips=allow_private_ips,
            timeout_secs=timeout_secs,
            timeout_ms=timeout_ms,
        )
        self.default_headers = HttpHeaders()
        self._auth_basic = BasicAuth(String(""), String(""))
        self._auth_bearer = BearerAuth(String(""))
        self._auth_mode = 0

    def __init__(out self, *, deinit move: Self):
        self.client = move.client^
        self.default_headers = move.default_headers^
        self._auth_basic = move._auth_basic^
        self._auth_bearer = move._auth_bearer^
        self._auth_mode = move._auth_mode

    def set_header(mut self, key: String, value: String):
        """Add or update a default header sent with every request."""
        for i in range(len(self.default_headers)):
            if _eq_ignore_case(self.default_headers._keys[i], key):
                self.default_headers._values[i] = value
                return
        self.default_headers.add(key, value)

    def set_auth(mut self, auth: BasicAuth):
        """Set Basic authentication applied to every request."""
        self._auth_basic = auth.copy()
        self._auth_mode = 1

    def set_auth(mut self, auth: BearerAuth):
        """Set Bearer token authentication applied to every request."""
        self._auth_bearer = auth.copy()
        self._auth_mode = 2

    def _merged(self, caller_headers: HttpHeaders) -> HttpHeaders:
        """Return merged headers: defaults + auth + caller (caller wins)."""
        var merged = HttpHeaders()
        for i in range(len(self.default_headers)):
            merged.add(self.default_headers._keys[i], self.default_headers._values[i])
        if self._auth_mode == 1 and not caller_headers.has("Authorization"):
            merged.add("Authorization", self._auth_basic.header())
        elif self._auth_mode == 2 and not caller_headers.has("Authorization"):
            merged.add("Authorization", self._auth_bearer.header())
        for i in range(len(caller_headers)):
            merged.add(caller_headers._keys[i], caller_headers._values[i])
        return merged^

    def get(mut self, url: String) raises -> HttpResponse:
        """Perform a GET request with session headers."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("GET", url, _no_body(), h)

    def get(mut self, url: String, headers: HttpHeaders) raises -> HttpResponse:
        """Perform a GET request merging caller headers with session defaults."""
        var h = self._merged(headers)
        return self.client._do_request("GET", url, _no_body(), h)

    def post(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform a POST request with session headers."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("POST", url, body.as_bytes(), h)

    def post(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a POST request merging caller headers with session defaults."""
        var h = self._merged(headers)
        return self.client._do_request("POST", url, body.as_bytes(), h)

    def put(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform a PUT request with session headers."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PUT", url, body.as_bytes(), h)

    def put(
        mut self, url: String, body: String, headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a PUT request merging caller headers with session defaults."""
        var h = self._merged(headers)
        return self.client._do_request("PUT", url, body.as_bytes(), h)

    def delete(mut self, url: String) raises -> HttpResponse:
        """Perform a DELETE request with session headers."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("DELETE", url, _no_body(), h)

    def patch(mut self, url: String, body: String) raises -> HttpResponse:
        """Perform a PATCH request with session headers."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PATCH", url, body.as_bytes(), h)

    # === Binary bodies and request() ===

    def post(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform a POST request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("POST", url, Span(body), h)

    def post(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a POST request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("POST", url, Span(body), h)

    def post(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform a POST request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("POST", url, body, h)

    def post(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a POST request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("POST", url, body, h)

    def put(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform a PUT request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PUT", url, Span(body), h)

    def put(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a PUT request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("PUT", url, Span(body), h)

    def put(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform a PUT request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PUT", url, body, h)

    def put(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a PUT request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("PUT", url, body, h)

    def patch(mut self, url: String, body: List[UInt8]) raises -> HttpResponse:
        """Perform a PATCH request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PATCH", url, Span(body), h)

    def patch(
        mut self, url: String, body: List[UInt8], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a PATCH request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("PATCH", url, Span(body), h)

    def patch(mut self, url: String, body: Span[UInt8, _]) raises -> HttpResponse:
        """Perform a PATCH request with session headers and a binary body."""
        var empty = HttpHeaders()
        var h = self._merged(empty)
        return self.client._do_request("PATCH", url, body, h)

    def patch(
        mut self, url: String, body: Span[UInt8, _], headers: HttpHeaders
    ) raises -> HttpResponse:
        """Perform a PATCH request merging caller headers with session defaults, binary body."""
        var h = self._merged(headers)
        return self.client._do_request("PATCH", url, body, h)

    def request(
        mut self, method: String, url: String, headers: HttpHeaders = HttpHeaders()
    ) raises -> HttpResponse:
        """Perform a request with any method, session headers and redirects (see HttpClient.request)."""
        var h = self._merged(headers)
        return self.client.request(method, url, h)

    def request(
        mut self,
        method: String,
        url: String,
        body: String,
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method and a body (see HttpClient.request)."""
        var h = self._merged(headers)
        return self.client.request(method, url, body, h)

    def request(
        mut self,
        method: String,
        url: String,
        body: List[UInt8],
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method and a binary body (see HttpClient.request)."""
        var h = self._merged(headers)
        return self.client.request(method, url, Span(body), h)

    def request(
        mut self,
        method: String,
        url: String,
        body: Span[UInt8, _],
        headers: HttpHeaders = HttpHeaders(),
    ) raises -> HttpResponse:
        """Perform a request with any method and a binary body (see HttpClient.request)."""
        var h = self._merged(headers)
        return self.client.request(method, url, body, h)

    def request_many(mut self, reqs: List[Request]) raises -> List[HttpResponse]:
        """Run several requests with session headers merged into each (see HttpClient.request_many)."""
        var merged = List[Request]()
        for i in range(len(reqs)):
            merged.append(
                Request(reqs[i].method, reqs[i].url, self._merged(reqs[i].headers), reqs[i].body)
            )
        return self.client.request_many(merged)
