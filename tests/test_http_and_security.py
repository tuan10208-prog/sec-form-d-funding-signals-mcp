#!/usr/bin/env python3
"""Offline tests for IPv4-first SEC transport, User-Agent WAF guard, Token Bucket, and stream limits."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import socket
import threading
import unittest
import zlib

from src.sec_http import (
    DEFAULT_SEC_USER_AGENT,
    SecHttpClient,
    SecHttpError,
    SecPayloadTooLargeError,
    SecRateLimitError,
    SecSecurityError,
    SecUserAgentError,
    TokenBucketRateLimiter,
    decompress_and_read_stream,
    is_public_ip_address,
    parse_retry_after,
    resolve_ipv4_first,
    validate_sec_url,
    validate_sec_user_agent,
)


class HttpAndSecurityTests(unittest.TestCase):
    def test_ipv4_first_orders_af_inet_before_af_inet6(self) -> None:
        def fake_resolver(host: str, port: int, family: int, socktype: int):
            return [
                (socket.AF_INET6, socktype, 6, "", ("2600:1407:3c00::172", port, 0, 0)),
                (socket.AF_INET6, socktype, 6, "", ("2600:1407:3c00::173", port, 0, 0)),
                (socket.AF_INET, socktype, 6, "", ("23.35.72.14", port)),
                (socket.AF_INET, socktype, 6, "", ("23.35.72.15", port)),
            ]

        targets = resolve_ipv4_first("www.sec.gov", 443, resolver=fake_resolver)
        self.assertEqual([t[0] for t in targets], [socket.AF_INET, socket.AF_INET, socket.AF_INET6, socket.AF_INET6])
        self.assertEqual(targets[0][3][0], "23.35.72.14")

    def test_ipv4_first_rejects_empty_and_private_dns_targets(self) -> None:
        def private_resolver(host: str, port: int, family: int, socktype: int):
            return [(socket.AF_INET, socktype, 6, "", ("127.0.0.1", port))]

        with self.assertRaises(SecSecurityError):
            resolve_ipv4_first("www.sec.gov", 443, resolver=private_resolver)

        with self.assertRaises(SecSecurityError):
            resolve_ipv4_first("evil.example.com", 443, resolver=lambda *_: [])

    def test_public_ip_address_blocks_private_loopback_cgnat_and_v6_mapped(self) -> None:
        self.assertTrue(is_public_ip_address("23.35.72.14"))
        self.assertTrue(is_public_ip_address("2600:1407:3c00::172"))
        for bad_ip in ("127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "not-an-ip"):
            self.assertFalse(is_public_ip_address(bad_ip), msg=bad_ip)

    def test_sec_url_allowlist_accepts_only_sec_https(self) -> None:
        validate_sec_url("https://efts.sec.gov/LATEST/search-index?forms=D")
        validate_sec_url("https://www.sec.gov/Archives/edgar/data/123/000123/primary_doc.xml")
        validate_sec_url("https://data.sec.gov/submissions/CIK0000000123.json")

        for bad_url in (
            "",
            "http://www.sec.gov/Archives/doc.xml",
            "https://evil.example.com/Archives/doc.xml",
            "https://www.sec.gov:8443/Archives/doc.xml",
            "https://user:pass@www.sec.gov/Archives/doc.xml",
        ):
            with self.assertRaises(SecSecurityError, msg=bad_url):
                validate_sec_url(bad_url)

    def test_redirect_off_sec_allowlist_is_blocked(self) -> None:
        def redirect_transport(url: str, headers: dict[str, str], timeout: float):
            return 302, {"Location": "https://evil.attacker.com/leak"}, lambda n: b"", lambda: None

        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=redirect_transport)
        with self.assertRaises(SecSecurityError):
            client.get("https://www.sec.gov/Archives/edgar/data/1/2/primary_doc.xml")

    def test_default_sec_user_agent_is_waf_compliant(self) -> None:
        self.assertEqual(DEFAULT_SEC_USER_AGENT, "AureliaFormDMonitor/1.0 (ops@aurelia-labs.dev)")
        self.assertEqual(validate_sec_user_agent(None), DEFAULT_SEC_USER_AGENT)
        self.assertEqual(validate_sec_user_agent("   "), DEFAULT_SEC_USER_AGENT)
        self.assertEqual(validate_sec_user_agent("AcmeResearch/2.0 (team@acme.ai)"), "AcmeResearch/2.0 (team@acme.ai)")

    def test_waf_guard_rejects_github_noreply_and_generic_agents(self) -> None:
        for bad_ua in (
            "AureliaBot/1.0 (tuan10208-prog@users.noreply.github.com)",
            "Bot/1.0 (DEV@USERS.NOREPLY.GITHUB.COM)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "python-urllib/3.12",
            "curl/8.4.0",
            "OnlyAppNameNoEmail",
        ):
            with self.assertRaises(SecUserAgentError, msg=bad_ua):
                validate_sec_user_agent(bad_ua)

        with self.assertRaises(SecUserAgentError):
            SecHttpClient(user_agent="BadBot/1.0 (foo@users.noreply.github.com)")

    def test_token_bucket_rejects_rate_above_six_rps(self) -> None:
        with self.assertRaises(ValueError):
            TokenBucketRateLimiter(rate=6.1, capacity=3.0)
        with self.assertRaises(ValueError):
            TokenBucketRateLimiter(rate=0.0, capacity=3.0)
        with self.assertRaises(ValueError):
            TokenBucketRateLimiter(rate=5.0, capacity=0.5)

    def test_token_bucket_burst_and_pacing(self) -> None:
        sleeps: list[float] = []
        tb = TokenBucketRateLimiter(rate=6.0, capacity=3.0, clock=lambda: 0.0, sleeper=lambda d: sleeps.append(d))
        self.assertEqual(tb.acquire(), 0.0)
        self.assertEqual(tb.acquire(), 0.0)
        self.assertEqual(tb.acquire(), 0.0)
        self.assertAlmostEqual(tb.acquire(), 1.0 / 6.0, places=5)
        self.assertAlmostEqual(tb.acquire(), 2.0 / 6.0, places=5)
        self.assertEqual(len(sleeps), 2)

    def test_token_bucket_thread_safe_under_concurrent_workers(self) -> None:
        conc_sleeps: list[float] = []
        conc_lock = threading.Lock()

        def record_sleep(d: float) -> None:
            with conc_lock:
                conc_sleeps.append(d)

        tb = TokenBucketRateLimiter(rate=6.0, capacity=3.0, clock=lambda: 10.0, sleeper=record_sleep)
        with ThreadPoolExecutor(max_workers=8) as pool:
            waits = list(pool.map(lambda _: tb.acquire(), range(7)))
        self.assertEqual(sum(1 for w in waits if w == 0.0), 3)
        self.assertEqual(len(conc_sleeps), 4)
        self.assertAlmostEqual(max(waits), 4.0 / 6.0, places=5)

    def test_gzip_and_deflate_decompression_with_size_cap(self) -> None:
        payload = b"<edgarSubmission>ok</edgarSubmission>"
        gz = zlib.compress(payload, wbits=16 + zlib.MAX_WBITS)
        raw_out, comp_sz, decomp_sz = decompress_and_read_stream(
            io.BytesIO(gz).read,
            content_encoding="gzip",
            max_compressed_bytes=1024,
            max_decompressed_bytes=1024,
        )
        self.assertEqual(raw_out, payload)
        self.assertEqual(comp_sz, len(gz))
        self.assertEqual(decomp_sz, len(payload))

        deflated = zlib.compress(payload)
        raw_def, _, _ = decompress_and_read_stream(io.BytesIO(deflated).read, content_encoding="deflate")
        self.assertEqual(raw_def, payload)

    def test_stream_rejects_oversized_compressed_or_decompressed_payload(self) -> None:
        big_gz = zlib.compress(b"A" * 5000, wbits=16 + zlib.MAX_WBITS)
        with self.assertRaises(SecPayloadTooLargeError):
            decompress_and_read_stream(
                io.BytesIO(big_gz).read,
                content_encoding="gzip",
                max_compressed_bytes=10000,
                max_decompressed_bytes=1024,
            )
        with self.assertRaises(SecPayloadTooLargeError):
            decompress_and_read_stream(
                io.BytesIO(b"X" * 2048).read,
                content_encoding="",
                max_compressed_bytes=1024,
                max_decompressed_bytes=4096,
            )

    def test_retry_after_parser_and_429_503_backoff(self) -> None:
        self.assertEqual(parse_retry_after("2.5"), 2.5)
        self.assertIsNone(parse_retry_after(""))
        calls = {"n": 0}
        sleeps: list[float] = []

        def flaky_transport(url: str, headers: dict[str, str], timeout: float):
            calls["n"] += 1
            if calls["n"] == 1:
                return 429, {"Retry-After": "1"}, io.BytesIO(b"Slow down").read, lambda: None
            return 200, {}, io.BytesIO(b'{"ok":true}').read, lambda: None

        client = SecHttpClient(
            rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None),
            transport=flaky_transport,
            sleeper=lambda d: sleeps.append(d),
        )
        resp = client.get("https://efts.sec.gov/LATEST/search-index?forms=D")
        self.assertEqual(resp.status, 200)
        self.assertEqual(calls["n"], 2)
        self.assertEqual(sleeps, [1.0])

    def test_http_403_raises_sec_rate_limit_error(self) -> None:
        waf_client = SecHttpClient(
            rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None),
            transport=lambda url, headers, timeout: (403, {}, io.BytesIO(b"Forbidden").read, lambda: None),
        )
        with self.assertRaises(SecRateLimitError) as ctx:
            waf_client.get("https://www.sec.gov/Archives/edgar/data/1/2/primary_doc.xml")
        self.assertEqual(ctx.exception.status, 403)

    def test_corrupt_gzip_stream_retries_and_wraps_zlib_error_as_sec_http_error(self) -> None:
        calls = {"n": 0}

        def corrupt_gz_transport(url: str, headers: dict[str, str], timeout: float):
            calls["n"] += 1
            return 200, {"Content-Encoding": "gzip"}, io.BytesIO(b"not-valid-gzip-bytes").read, lambda: None

        client = SecHttpClient(
            rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None),
            transport=corrupt_gz_transport,
            sleeper=lambda _: None,
        )
        with self.assertRaises(SecHttpError):
            client.get("https://www.sec.gov/Archives/edgar/data/1/2/primary_doc.xml")
        self.assertEqual(calls["n"], 3)


if __name__ == "__main__":
    unittest.main()
