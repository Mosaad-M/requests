# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

A **pure-Mojo HTTP client** with no Python interop, no C wrappers and no OpenSSL. HTTP/1.1 and HTTP/2 (negotiated by ALPN over TLS), GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS, JSON responses, cookies, redirects, an HTTP CONNECT proxy, transparent gzip/deflate/zstd/brotli decompression.

Mojo `>=1.2.0`, tested on 1.2.0 and 1.3.0 (needs tls >= 1.14.1 and json >= 3.1.1 on 1.3.0; stable channel `https://conda.modular.com/max`), managed with **pixi**. Packages are published as `requests` in the [mojo-pkg](https://github.com/Mosaad-M/mojo-pkg) registry (`mojoproject.toml` is the package manifest; `pixi.toml` is the dev environment). Releases are git tags `vX.Y.Z`; the registry entry lives in `mojo-pkg-index`.

## Ecosystem

Sibling repos under `Mosaad-M/` (cloned next to this one in `~/Documents/github/`), consumed through `mojo-pkg`, **not** symlinks:

```
tcp ──► tls ──► requests        url, json ──► requests
tcp + tls + url ──► websocket ──► cdp      tcp + tls ──► pg
flatbuffers ──► arrow ──► fhir-arrow, hl7-arrow, 1brc_arrow
```

- `mojoproject.toml` declares `tls`, `tcp`, `url`, `json` with minimum versions; `mojo.lock` pins them.
- `mojo-pkg install` downloads them to `~/.mojo/packages/<name>/<version>` and writes `.mojo_flags` (git-ignored, machine-local `-I` paths). `build_and_run.sh` passes `.mojo_flags` to `mojo build`.
- A change that needs new upstream behaviour means a new tcp/tls release first, then bump the floor here.
- Only `requests` and `websocket`/`pg`/`cdp` share tcp/tls: a tls/tcp API change affects them all.

## Files

| File | Purpose |
|------|---------|
| `http_client.mojo` | `HttpClient` (+ `Session`, `StreamResponse`, `HttpResponse`, `HttpHeaders`, auth helpers), HTTP/1.1 protocol, pools, cookies, redirects, deadline/retries, `get_many` / `request_many` |
| `h2.mojo` | HTTP/2 framing (RFC 9113) |
| `h2_conn.mojo` | HTTP/2 connection: preface/SETTINGS, `h2_request`, `h2_request_many` (multiplexing), flow control |
| `hpack.mojo` | HPACK (RFC 7541) encode/decode, `hpack_decode_block(..., max_list)` |
| `codecs.mojo`, `zlib_decompress.mojo`, `zstd_decompress.mojo`, `brotli_decompress.mojo` | Compression libraries opened at runtime with `dlopen` (no linker flags) |
| `psl.mojo` | Curated public-suffix list for cookie domain checks |
| `main.mojo` | Demo (needs internet) |
| `bench_profile.mojo`, `bench_h2.mojo` | Benchmarks (`bench_h2` needs the local test servers) |
| `test_*.mojo`, `test_*server.py`, `h2_raw_peer.py`, `h1_peer.py`, `certs/` | Tests and their servers; `certs/` (git-ignored) holds a throwaway test CA and localhost cert that `test_h2_server.py` generates with openssl on first run; never commit it |

## Build & Test

```bash
pixi run run               # demo
pixi run test              # test_resilience (45) + test_framing (51) + test_client (144 HTTP + 4 HTTPS) against test_server.py
pixi run test-h2-local     # 54 HTTP/2 tests against test_h2_server.py (python `h2` package, ports 18443-18446; 18446 is TLS 1.2 only) and h2_raw_peer.py (port 18447, hand-written frames)
pixi run test-h1-multi     # 49 request_many tests over several HTTP/1.1 connections against h1_peer.py (ports 18448-18451) and test_proxy_server.py
pixi run test-alpn         # 1: HTTPS server answering no ALPN protocol gets HTTP/1.1 on one connection (test_alpn_fallback.mojo, alpn_test_server.py)
pixi run test-hpack        # 130
pixi run test-h2           # 70 (framing)
pixi run test-h2-conn      # 4  (public internet)
pixi run test-h2-client    # 3  (public internet)
pixi run test-std-compat   # 1
pixi run fuzz              # mutation fuzzers (fuzz/): h1 framing/parse, chunk decoder, hpack, h2 frames, cookie jar; `bash fuzz/run.sh [iters] [seed ...]`
pixi run bash build_and_run.sh bench_h2.mojo   # with both test servers running
```

- `mojo run` (JIT) is not used; everything goes through `mojo build` via `build_and_run.sh`.
- `test_client` ends by calling `/shutdown` on `test_server.py`, so `test_resilience` and `test_framing` run first in the `test` task.
- `test_framing` talks to a raw keep-alive listener (port 18083) and follows every case with a **POST** on the same client: HttpClient replays a failed GET on a fresh connection, which would hide bytes left on a pooled connection. A response that must be rejected sends its head and body in separate writes, so it cannot pass by luck.
- Tests that must prove a *negative* (flow control, deadlines) are verified by mutation: break the code, confirm the test fails. The h2 server credits uploaded data back 30 ms late on purpose, so a client that ignores flow control gets dropped. HttpClient silently retries a failed pooled request on a fresh connection, so a test that must see a protocol failure should use the raw `h2_request` on a hand-made `Http2Conn` (see `test_raw_upload_obeys_peer_windows`).
- Run `pixi run fuzz` (100000 iterations x 3 seeds, a few minutes) after touching a parser, and before a release that does. CI runs it on every PR (50000 x seeds 1 2) and `fuzz-weekly.yml` (Sundays) runs a random seed at 300000; a failure prints the command that reproduces it. `nightly-mojo.yml` (Mondays) builds and runs the suites on the newest Mojo nightly (it rewrites the pixi channel to `max-nightly`); a failure there means a compiler change is coming, not that master is broken. It fails on an abort or hang; parse errors are counted, not failures. `fuzz_bytes` skips the cookie mode (invalid UTF-8 trips a stdlib assert when the harness builds the cookie String).
- `test-h2-conn`/`test-h2-client`/HTTPS tests use the public internet and can flake.

## Public settings on `HttpClient` (all default to the previous behaviour)

| Field | Default | Meaning |
|-------|---------|---------|
| `allow_private_ips` (ctor) | `False` | Block loopback/private/link-local/CGNAT targets, checked on the **resolved** address at connect time (rebinding-safe) |
| `timeout_secs` (ctor) | 30 | Per-socket send/recv timeout (seconds) |
| `timeout_ms` (ctor) | 0 (use `timeout_secs`) | Same in milliseconds; > 0 wins over `timeout_secs` (which may then be 0) |
| `total_timeout_secs` / `total_timeout_ms` | 0 (off) | Deadline for a whole call incl. redirects, retries and body reads. Raises `TimeoutError`. `total_timeout_ms` > 0 wins over the seconds field. Every read (HTTP, HTTPS, h2, pooled or fresh) is capped to the time left (ms; the kernel rounds to its tick, a few ms). If a retry's wait would pass the deadline, the last response is returned instead |
| `max_retries` / `retry_backoff_ms` / `retry_non_idempotent` | 0 / 200 / False | Retry connect/read failures and 429/502/503/504; idempotent methods only unless opted in; exponential backoff with jitter capped at 30 s; `Retry-After` (seconds) honoured up to 60 s |
| `max_response_bytes` | 100 MB | Body cap, HTTP/1.1 (Content-Length, chunked, close-delimited) and HTTP/2; raising it above 100 MB works for Content-Length, chunked and close-delimited bodies (the chunk decoder took the 100 MB constant until 1.11.1). `get_stream` body is uncapped; its header block is capped by `max_header_bytes` |
| `max_header_bytes` | 1 MB | Header block cap (HTTP/1.1 and HTTP/2, compressed, decoded, and cumulative with trailers) |
| `max_batch_bytes` | 1 GB | Body bytes one `get_many` batch may hold; a stream past it is re-fetched alone |
| `max_connections_per_host` | 1 | `request_many` on an HTTP/1.1 host (HTTPS or plain) runs up to this many requests at once on separate connections from one thread (needs tls >= 1.13.0: `try_recv`, `pending`). 1 = one at a time, the previous behaviour. Idle batch connections stay pooled: four in the pool slots, the rest in `_h1_idle` (at most this many in all, 64 overall). Not part of `get_many`'s HTTP/2 path |
| `default_content_type` | `application/json` | Content-Type for a body sent without one; `""` sends none. Empty POST/PUT/PATCH send `Content-Length: 0` |
| `decompress` | True | False sends no `Accept-Encoding` and returns bodies as sent (Content-Length/Range then describe the bytes received) |
| `trust_env` | True | False ignores `HTTP(S)_PROXY` and `NO_PROXY` (an explicit `proxy_url` still applies) |
| `connections_opened` (read-only) | 0 | TCP connections this client has opened; compare with requests made to check keep-alive pooling |
| `max_redirects`, `follow_redirects`, `redirect_same_host_only`, `pool_idle_timeout_secs`, `proxy_url` | | as before |

`request_many(List[Request])` (`Request(method, url, headers, body)`; `get_many(urls, headers)` is a wrapper) multiplexes safe requests (GET, HEAD, OPTIONS) on the same HTTPS host that speaks HTTP/2 (first request of a host goes alone to open the connection); each has its own headers and body. Everything else (PUT, DELETE, POST, PATCH, plain HTTP, HTTP/1.1-only hosts) goes one by one through `request()`. It does not need threads. Streams that fail or redirect are sent again through `request()`; only safe methods are batched, so the batch never repeats a request with side effects. Headers of every request are validated before anything is sent. `Session.request_many` merges session headers into each request.

## Key Design Decisions

- **Bodies are bytes inside, String at the edge**: the request path (`_follow_redirects` ... `_h2_do_request`) takes `Span[Byte, _]`. `post/put/patch/delete` take `String`, `List[UInt8]` or `Span[UInt8]` (a String passes `as_bytes()`, no copy); `HttpResponse.body` stays a String and `content()` (zero-copy view) / `to_bytes()` (owned copy) read it as bytes. `request(method, url, [body], [headers])` (client and Session) follows redirects for every method, unlike the verb methods: 303 turns any method but HEAD into GET, 301/302 turn only POST into GET (body, Content-Type/Length/Encoding and Transfer-Encoding dropped), 307/308 keep method and body (credentials are stripped on a new origin, the body is not). Binary uploads set their own Content-Type or `default_content_type = ""`.

- **Pure Mojo stack**: TLS is the `tls` package (no OpenSSL); sockets are the `tcp` package. Compression libs are loaded with `dlopen` at runtime, so programs need no linker flags.
- **UnsafePointer-based parsing** for HTTP/URL/JSON hot paths, materialising `String` once. `String(unsafe_from_utf8=list^)` (no NUL terminator; Mojo 1.2 only has the `Span` overload, so this copies and `^` does nothing).
- **Keep-alive pools**: LRU-4 per scheme (HTTP, TLS/HTTP1, HTTP/2). A request that fails on a pooled connection is replayed on a fresh one only if it is idempotent (or `retry_non_idempotent`), as in Go; deadline expiry and size-limit violations are never replayed.
- **ALPN is the only way to h2**: a TLS connection with no ALPN answer is HTTP/1.1 on that same connection (no HTTP/2 preface probe, no second handshake). Needs tls >= 1.11.0, which reports the ALPN result on TLS 1.2 too.
- **HTTP/2**: one connection per host:port, up to 4 pooled. `h2_request` is `h2_request_many` with one request. Stream state lives in parallel lists indexed by request; stream id of request `i` is `first_id + 2*i`. Header blocks are always HPACK-decoded, even for finished streams, to keep the dynamic table in sync. DATA frames are split into TLS records of at most 16384 bytes (a full 16384-byte frame plus its 9-byte header exceeds the TLS record limit).
- **Receive windows**: we advertise `H2_RECV_WINDOW` (4 MiB) per stream and raise the connection window to it with a WINDOW_UPDATE in the same write as the preface. DATA is credited back in half-window batches (`Http2Conn._recv_unacked` for the connection, a per-call list for streams); every DATA frame, including padding and frames for finished or unknown streams, counts toward the connection credit. With the default 65535 window and a WINDOW_UPDATE per frame, h2 downloads ran at half HTTP/1.1 speed (issue #35).
- **HTTP/1.1 batches** (`_h1_batch`): one thread, up to `max_connections_per_host` connections, each carrying one request. TLS connections are read with `TlsSocket.try_recv` (checking `pending()` first, because poll cannot see buffered records) and plain ones with a non-blocking `recv_bytes`; `poll_fds` waits for the rest. `_h1_scan` finds where each response ends and only handles Content-Length bodies (HEAD, 204, 304 and interim 1xx included); chunked or close-delimited answers, redirects, retryable statuses, failed or silent connections and a response past `max_batch_bytes` go through `request()`, which is safe because only GET, HEAD and OPTIONS are batched. Size limits and the deadline raise. A pooled connection that fails before any byte arrives is treated as stale and its request is queued for another connection. Plain connections are non-blocking only while the batch runs (blocking again for sends and when pooled). Batch connections offer ALPN `http/1.1` only.
- **HTTP/2 DATA is read in place**: `_read_frame_lazy` leaves a DATA payload in the TLS buffer (`ensure`/`buffered`/`consume`, tls >= 1.14.0) and the DATA branch of `h2_request_many` copies it once, into the stream body, then calls `consume` once at the end of the branch (every other frame type is copied into an `Http2Frame` as before). A path that skips that `consume` leaves the connection misaligned. The body is reserved from `content-length` on the first non-empty DATA frame, capped at 4 MiB, `max_body` and the batch headroom.
- **Conn-level send window** is changed only by WINDOW_UPDATE on stream 0, never by SETTINGS_INITIAL_WINDOW_SIZE (that only moves stream windows).
- **Response framing (HTTP/1.1)**: `_frame_from_headers` is the only code that reads `Content-Length` / `Transfer-Encoding`; the receive loops, `get_stream` and `_parse_response` all use it, so they cannot disagree. Only a header *name* counts. Invalid, non-numeric or conflicting `Content-Length` (a comma list of equal values is fine), whitespace before the colon or a line continuation inside Content-Length/Transfer-Encoding, and a transfer coding other than `chunked`/`identity` (or `chunked` not last) raise `ParseError`. `Transfer-Encoding` wins over `Content-Length`. The connection is not returned to the pool when both were sent or when bytes follow a Content-Length body (`_connection_reusable`). Chunked trailers are consumed.
- **Error categories** (`String(e).startswith(...)`): `HTTPError`, `ConnectionError`, `TooManyRedirects`, `ValidationError`, `ParseError`, `ChunkedBodyError`, `TimeoutError`. Raw `tcp:`/`tls:` errors can also surface from lower layers.
- **Mojo 1.2 gotchas**: `def` not `fn`; `len(String)` is an error (use `byte_length()`); methods that mutate the client (`_accept_encoding`, `_jar_cookie_for`) need `mut self`; do not pass `self.field` and `self.method()` as two arguments of one call.

## Security

- **Input validation**: CRLF injection rejected in header keys/values and paths; method must be A-Z; port 1-65535; hosts reject NUL/CR/LF/space/slash.
- **Response hardening**: chunk-size caps, truncation detection, status/version validation, header and body caps (above), HPACK decoded-list cap (`max_list`), decompression ratio (256x) and absolute (512 MB) caps, h2 frames above 16384 bytes rejected, PUSH_PROMISE refused (we send ENABLE_PUSH=0).
- **Network**: SSRF filter on resolved addresses, TLS certificate and hostname verification (tls package), `Authorization`, `Cookie` and `Proxy-Authorization` stripped when a redirect changes scheme, host or port, cookie jar checks the public-suffix list and requires `Domain` to cover the request host (jar capped at 3000 cookies of 4096 bytes; every `Set-Cookie` header is stored; entries are keyed by name, domain and path; `Max-Age` wins over `Expires`; a cookie without `Path` gets the RFC 6265 default path), control characters rejected in header names/values/paths and cookies, a chunked body or `get_stream` Content-Length body cut short raises, HPACK size updates above our advertised 65536 are errors.
- Known gaps: `allow_private_ips` is not applied to the target of a proxied request (the proxy resolves it; the proxy itself is trusted); no revocation checking and no session resumption (tls package); decompressed output is capped by `max_response_bytes` and the 256x ratio; new cookies are dropped once the jar is full (no eviction); a chunked `get_stream` returns raw chunk framing and does not detect truncation; `Retry-After` HTTP-date form is not parsed; h2 request header blocks larger than the peer's max frame size are rejected (no CONTINUATION on send).
