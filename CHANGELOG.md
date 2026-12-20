# Changelog

Notes for each release are on the [releases page](https://github.com/Mosaad-M/requests/releases).
This file records changes that affect which version you should use.

- 1.15.3: no code change. Requires tls >= 1.14.1 and json >= 3.1.1, the first versions that build (tls) and iterate arrays and objects correctly (json) on Mojo 1.3.0. Works on Mojo 1.2.0 and 1.3.0.
- 1.15.2: bug fixes, no API change except `HttpHeaders.get_all`. Every `Set-Cookie` header is stored (only the first was). `Expires` is honoured, so a logout that expires a cookie removes it. The cookie jar key is name, domain and path, and a cookie without `Path` gets the directory of the request path as its default (RFC 6265 5.1.4; it was always `/`), so a cookie set from `/x/login` is no longer sent to `/z`, and a `Max-Age=0` without `Path` only deletes the cookie of its own directory. A redirect `Location` of `//host/path` goes to that host, an upper-case `HTTP://` is absolute, and a `?query` Location keeps the base path. A caller's `Content-Length` no longer duplicates the client's own.
- 1.15.1: HTTP/2 downloads use about 6% (Linux) to 12% (macOS) less CPU (DATA frames are read in place from the TLS buffer). No API change. Needs tls >= 1.14.0.
- 1.15.0: `max_connections_per_host`: `request_many` runs requests to an HTTP/1.1 host on several connections from one thread (opt-in, default 1). Needs tls >= 1.13.0 and tcp >= 2.2.2. tcp 2.2.0 and 2.2.1 can zero the first 8 bytes of some plain-HTTP reads (a body read with a total deadline, `get_stream`), which also affects 1.14.x: use tcp >= 2.2.2.
- 1.14.1: HTTP/2 downloads are about 2.5x faster (1 MiB: 405 to 1144 MB/s, 64 MiB: 442 to 1901 MB/s on a local server). No API change.
- 1.14.0: millisecond timeouts (`timeout_ms`, `total_timeout_ms`). Needs tls >= 1.12.0 and tcp >= 2.2.0.
- 1.13.0: `request_many`, which runs requests with their own methods, headers and bodies on one HTTP/2 connection.
- 1.6.0 and later need Mojo >= 1.2.0. On Mojo 1.0 or 1.1, use 1.5.0.
