#!/usr/bin/env python3
"""Pure-HTTP SEC EDGAR transport with IPv4-first socket preference, certifi TLS, Token Bucket, and WAF UA guard."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from typing import Any
import urllib.parse
import zlib

try:
    import certifi  # type: ignore[import-not-found]

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:  # pragma: no cover
    _SSL_CTX = ssl.create_default_context()

DEFAULT_SEC_USER_AGENT = "AureliaFormDMonitor/1.0 (ops@aurelia-labs.dev)"
ALLOWED_SEC_HOSTS: frozenset[str] = frozenset({"efts.sec.gov", "www.sec.gov", "data.sec.gov"})

MAX_RATE_LIMIT_RPS = 6.0
DEFAULT_BURST_CAPACITY = 3.0
DEFAULT_REQUEST_TIMEOUT_SECS = 15.0
MAX_COMPRESSED_BYTES = 4 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024
STREAM_CHUNK_BYTES = 64 * 1024
MAX_REDIRECT_HOPS = 2
MAX_RETRY_ATTEMPTS = 2
MAX_RETRY_AFTER_SECS = 5.0

_FORBIDDEN_UA_SUBSTRINGS: tuple[str, ...] = (
    "@users.noreply.github.com",
)
_GENERIC_UA_PREFIXES: tuple[str, ...] = (
    "mozilla/",
    "python-urllib",
    "python-requests",
    "curl/",
    "wget/",
    "httpie/",
    "postmanruntime/",
)
_UA_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_UA_APP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,60}/[A-Za-z0-9._-]{1,24}\b")

ResolvedTarget = tuple[int, int, int, tuple[Any, ...]]


class SecHttpError(RuntimeError):
    """Base transport error for SEC EDGAR HTTP calls."""

    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class SecUserAgentError(SecHttpError, ValueError):
    """Raised when a configured SEC User-Agent violates SEC fair-access or WAF rules."""


class SecSecurityError(SecHttpError):
    """Raised when a target URL or resolved IP fails SEC host/SSRF policy."""


class SecPayloadTooLargeError(SecHttpError):
    """Raised when streaming response size exceeds configured safety limits."""


class SecRateLimitError(SecHttpError):
    """Raised when SEC EDGAR returns persistent 403/429/503 throttling after bounded retries."""


@dataclass(frozen=True)
class SecHttpResponse:
    """Decoded HTTP response returned by SecHttpClient."""

    status: int
    headers: dict[str, str]
    final_url: str
    body: bytes
    compressed_bytes: int
    decompressed_bytes: int


def validate_sec_user_agent(user_agent: str | None) -> str:
    """Validate and return an SEC-compliant User-Agent string, rejecting WAF-blocked GitHub noreply patterns."""
    if user_agent is None:
        return DEFAULT_SEC_USER_AGENT
    cleaned = " ".join(str(user_agent).split()).strip()
    if not cleaned:
        return DEFAULT_SEC_USER_AGENT

    low = cleaned.lower()
    for bad in _FORBIDDEN_UA_SUBSTRINGS:
        if bad in low:
            raise SecUserAgentError(
                f"Forbidden SEC User-Agent containing '{bad}' (triggers SEC WAF HTTP 403). "
                f"Use a valid contact address such as '{DEFAULT_SEC_USER_AGENT}'."
            )

    for generic in _GENERIC_UA_PREFIXES:
        if low.startswith(generic):
            raise SecUserAgentError(
                "Generic browser/tool User-Agent rejected by SEC fair-access policy; "
                "use 'AppName/Version (contact@domain.com)'."
            )

    if not _UA_APP_RE.search(cleaned) or not _UA_EMAIL_RE.search(cleaned):
        raise SecUserAgentError(
            "SEC EDGAR User-Agent must match 'AppName/Version (contact@domain.com)' with a real contact email."
        )
    return cleaned


def is_public_ip_address(ip_str: str) -> bool:
    """Return True iff the IP address is globally routable (blocks loopback, RFC 1918, metadata, CGNAT)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0].strip())
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return False
        if ip_obj in ipaddress.ip_network("198.18.0.0/15"):
            return False
    return ip_obj.is_global


def validate_sec_url(url: str) -> urllib.parse.SplitResult:
    """Ensure URL uses HTTPS and points strictly to an allowlisted SEC EDGAR hostname."""
    raw = str(url or "").strip()
    if not raw:
        raise SecSecurityError("Empty URL")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise SecSecurityError(f"Only https:// SEC URLs are permitted, got scheme={parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SecSecurityError("Userinfo credentials are not permitted in URLs")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in ALLOWED_SEC_HOSTS:
        raise SecSecurityError(f"Host {host!r} is outside SEC allowlist {sorted(ALLOWED_SEC_HOSTS)}")
    port = parsed.port
    if port is not None and port != 443:
        raise SecSecurityError(f"Non-443 port {port} is not permitted for SEC HTTPS endpoints")
    return parsed


def resolve_ipv4_first(
    host: str,
    port: int = 443,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[ResolvedTarget, ...]:
    """Resolve DNS targets with AF_INET (IPv4) strictly ordered ahead of AF_INET6 to avoid IPv6 blackholes."""
    clean_host = (host or "").strip().lower().rstrip(".")
    if clean_host not in ALLOWED_SEC_HOSTS:
        raise SecSecurityError(f"Host {clean_host!r} is outside SEC allowlist")
    fn = resolver or socket.getaddrinfo
    raw_infos = fn(clean_host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)

    v4_targets: list[ResolvedTarget] = []
    v6_targets: list[ResolvedTarget] = []
    seen_sockaddrs: set[tuple[int, tuple[Any, ...]]] = set()

    for af, socktype, proto, _canonname, sockaddr in raw_infos:
        if af not in (socket.AF_INET, socket.AF_INET6):
            continue
        if not isinstance(sockaddr, tuple) or not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not is_public_ip_address(ip_str):
            raise SecSecurityError(f"Blocked non-public resolved IP {ip_str!r} for {clean_host}")
        dedup_key = (af, sockaddr)
        if dedup_key in seen_sockaddrs:
            continue
        seen_sockaddrs.add(dedup_key)
        entry: ResolvedTarget = (af, socktype, proto, sockaddr)
        if af == socket.AF_INET:
            v4_targets.append(entry)
        else:
            v6_targets.append(entry)

    ordered = tuple(v4_targets + v6_targets)
    if not ordered:
        raise SecHttpError(f"No valid public IPv4/IPv6 targets resolved for {clean_host}")
    return ordered


def parse_retry_after(raw_value: str | None, *, now_epoch: float | None = None) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date)."""
    if not raw_value:
        return None
    text = raw_value.strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return max(0.0, float(text))
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = now_epoch if now_epoch is not None else time.time()
        return max(0.0, dt.timestamp() - now_ts)
    except Exception:
        return None


class TokenBucketRateLimiter:
    """Thread-safe reservation-scheduled Token Bucket limiter capped at <= 6.0 req/s (burst 3)."""

    def __init__(
        self,
        rate: float = MAX_RATE_LIMIT_RPS,
        capacity: float = DEFAULT_BURST_CAPACITY,
        *,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        if rate <= 0.0 or rate > MAX_RATE_LIMIT_RPS:
            raise ValueError(f"rate must be in (0, {MAX_RATE_LIMIT_RPS}], got {rate!r}")
        if capacity < 1.0:
            raise ValueError(f"capacity must be >= 1.0, got {capacity!r}")
        self._rate = float(rate)
        self._capacity = float(capacity)
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self._lock = threading.Lock()
        self._tokens = float(capacity)
        self._last_refill = self._clock()

    @property
    def rate(self) -> float:
        return self._rate

    @property
    def capacity(self) -> float:
        return self._capacity

    def acquire(self, *, deadline: float | None = None) -> float:
        """Reserve 1 token without sleeping inside the lock; returns seconds slept."""
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now
            self._tokens -= 1.0
            wait = 0.0 if self._tokens >= 0.0 else (-self._tokens) / self._rate
            if deadline is not None and now + wait > deadline:
                # Refund reservation before failing on deadline
                self._tokens = min(self._capacity, self._tokens + 1.0)
                raise SecHttpError("Deadline exceeded while waiting for SEC rate limiter", status=0)

        if wait > 0.0:
            self._sleeper(wait)
        return wait

    def apply_backoff(self, delay_seconds: float) -> None:
        """Push bucket debt forward when SEC returns HTTP 429/503 Retry-After."""
        if delay_seconds <= 0.0:
            return
        clamped = min(float(delay_seconds), MAX_RETRY_AFTER_SECS)
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now
            debt = -clamped * self._rate
            if debt < self._tokens:
                self._tokens = debt


DEFAULT_SEC_RATE_LIMITER = TokenBucketRateLimiter(rate=MAX_RATE_LIMIT_RPS, capacity=DEFAULT_BURST_CAPACITY)


def _connect_targets(targets: Iterable[ResolvedTarget], timeout: float) -> socket.socket:
    last_err: OSError | None = None
    for af, socktype, proto, sockaddr in targets:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise OSError("No reachable SEC IPv4/IPv6 targets")


class _IPv4FirstHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection using certifi SSL context and IPv4-first resolved targets."""

    def __init__(
        self,
        host: str,
        port: int = 443,
        *,
        targets: tuple[ResolvedTarget, ...],
        timeout: float,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=_SSL_CTX)
        self._targets = targets

    def connect(self) -> None:
        raw_sock = _connect_targets(self._targets, float(self.timeout or DEFAULT_REQUEST_TIMEOUT_SECS))
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def decompress_and_read_stream(
    read_chunk: Callable[[int], bytes],
    *,
    content_encoding: str,
    max_compressed_bytes: int = MAX_COMPRESSED_BYTES,
    max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
) -> tuple[bytes, int, int]:
    """Stream-read and safely decompress response body under hard compressed/decompressed caps."""
    enc = (content_encoding or "").strip().lower()
    decomp: Any = None
    if enc in ("gzip", "x-gzip"):
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        decomp = zlib.decompressobj(zlib.MAX_WBITS)

    chunks: list[bytes] = []
    compressed_total = 0
    decompressed_total = 0

    while True:
        chunk = read_chunk(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        compressed_total += len(chunk)
        if compressed_total > max_compressed_bytes:
            raise SecPayloadTooLargeError(f"Compressed payload exceeded {max_compressed_bytes} bytes", status=413)
        if decomp is None:
            if decompressed_total + len(chunk) > max_decompressed_bytes:
                raise SecPayloadTooLargeError(f"Response body exceeded {max_decompressed_bytes} bytes", status=413)
            chunks.append(chunk)
            decompressed_total += len(chunk)
        else:
            remaining = max_decompressed_bytes - decompressed_total
            out = decomp.decompress(chunk, max_length=remaining + 1)
            if len(out) > remaining or decomp.unconsumed_tail:
                raise SecPayloadTooLargeError(f"Decompressed payload exceeded {max_decompressed_bytes} bytes", status=413)
            chunks.append(out)
            decompressed_total += len(out)

    if decomp is not None:
        remaining = max_decompressed_bytes - decompressed_total
        tail = decomp.flush(remaining + 1)
        if len(tail) > remaining:
            raise SecPayloadTooLargeError(f"Flushed payload exceeded {max_decompressed_bytes} bytes", status=413)
        if tail:
            chunks.append(tail)
            decompressed_total += len(tail)

    return b"".join(chunks), compressed_total, decompressed_total


class SecHttpClient:
    """Polite SEC EDGAR HTTP client with IPv4-first connect, Token Bucket, certifi TLS, and UA validation."""

    def __init__(
        self,
        *,
        user_agent: str | None = None,
        rate_limiter: TokenBucketRateLimiter | None = None,
        resolver: Callable[..., list[Any]] | None = None,
        transport: Callable[..., tuple[int, Mapping[str, str], Callable[[int], bytes], Callable[[], None]]] | None = None,
        timeout: float = DEFAULT_REQUEST_TIMEOUT_SECS,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.user_agent = validate_sec_user_agent(user_agent)
        self.rate_limiter = rate_limiter or DEFAULT_SEC_RATE_LIMITER
        self._resolver = resolver
        self._transport = transport
        self.timeout = float(timeout)
        self._sleeper = sleeper or time.sleep

    def _raw_get(
        self,
        parsed: urllib.parse.SplitResult,
        *,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes, int, int]:
        url = urllib.parse.urlunsplit(parsed)
        if self._transport is not None:
            status, raw_hdrs, read_fn, close_fn = self._transport(url, headers=headers, timeout=timeout)
            norm_hdrs = {str(k).lower(): str(v) for k, v in (raw_hdrs or {}).items()}
            try:
                body, comp_len, decomp_len = decompress_and_read_stream(
                    read_fn,
                    content_encoding=norm_hdrs.get("content-encoding", ""),
                )
            finally:
                if callable(close_fn):
                    close_fn()
            return int(status), norm_hdrs, body, comp_len, decomp_len

        host = (parsed.hostname or "").strip().lower()
        targets = resolve_ipv4_first(host, 443, resolver=self._resolver)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        conn = _IPv4FirstHTTPSConnection(host, 443, targets=targets, timeout=timeout)
        try:
            conn.request("GET", req_path, headers=headers)
            resp = conn.getresponse()
            norm_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            body, comp_len, decomp_len = decompress_and_read_stream(
                resp.read,
                content_encoding=norm_hdrs.get("content-encoding", ""),
            )
            return int(resp.status), norm_hdrs, body, comp_len, decomp_len
        finally:
            conn.close()

    def get(
        self,
        url: str,
        *,
        accept: str = "*/*",
        deadline: float | None = None,
        timeout: float | None = None,
    ) -> SecHttpResponse:
        """Fetch an SEC URL with IPv4-first preference, Token Bucket throttling, redirect checks, and bounded retries."""
        current_url = str(url or "").strip()
        req_timeout = float(timeout if timeout is not None else self.timeout)

        for attempt in range(MAX_RETRY_ATTEMPTS + 1):
            hop_url = current_url
            for _hop in range(MAX_REDIRECT_HOPS + 1):
                parsed = validate_sec_url(hop_url)
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        raise SecHttpError("Request deadline exceeded", status=0)
                    eff_timeout = min(req_timeout, max(0.5, rem))
                else:
                    eff_timeout = req_timeout

                self.rate_limiter.acquire(deadline=deadline)
                headers = {
                    "User-Agent": self.user_agent,
                    "Accept": accept,
                    "Accept-Encoding": "gzip, deflate",
                    "Connection": "close",
                }
                try:
                    status, hdrs, body, comp_len, decomp_len = self._raw_get(
                        parsed,
                        headers=headers,
                        timeout=eff_timeout,
                    )
                except SecPayloadTooLargeError:
                    raise
                except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, zlib.error) as exc:
                    if attempt < MAX_RETRY_ATTEMPTS:
                        backoff = min(0.5 * (attempt + 1), MAX_RETRY_AFTER_SECS)
                        if deadline is None or time.monotonic() + backoff < deadline:
                            self._sleeper(backoff)
                            break
                    raise SecHttpError(f"Network/stream error contacting SEC EDGAR: {type(exc).__name__}: {exc}") from exc

                if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                    hop_url = urllib.parse.urljoin(hop_url, hdrs["location"])
                    validate_sec_url(hop_url)
                    continue

                if status in (429, 503):
                    retry_after = parse_retry_after(hdrs.get("retry-after"))
                    delay = min(retry_after if retry_after is not None else (0.75 * (attempt + 1)), MAX_RETRY_AFTER_SECS)
                    self.rate_limiter.apply_backoff(delay)
                    if attempt < MAX_RETRY_ATTEMPTS:
                        if deadline is None or time.monotonic() + delay < deadline:
                            self._sleeper(delay)
                            break
                    raise SecRateLimitError(f"SEC EDGAR throttled request with HTTP {status}", status=status)

                if status == 403:
                    raise SecRateLimitError(
                        "SEC EDGAR returned HTTP 403 (check User-Agent contact format and request rate <= 6 req/s)",
                        status=403,
                    )

                return SecHttpResponse(
                    status=status,
                    headers=hdrs,
                    final_url=hop_url,
                    body=body,
                    compressed_bytes=comp_len,
                    decompressed_bytes=decomp_len,
                )
            else:
                raise SecSecurityError(f"Exceeded max redirect hops ({MAX_REDIRECT_HOPS}) for {current_url}")

        raise SecHttpError(f"Failed fetching SEC URL after retries: {current_url}")
