#!/usr/bin/env python3
"""Apify Pay-Per-Event Actor, Multi-Tenant Standby HTTP MCP server, and free 0-credit CLI entrypoint."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import math
import os
import signal
import sys
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

from .edgar_client import (
    DEFAULT_MAX_WORKERS,
    extract_form_d_filings,
    redact_filing_for_charge_limit,
)
from .mcp_server import (
    DEFAULT_DAYS_BACK,
    DEFAULT_MAX_FILINGS,
    TOOL_NAME,
    _text_result as _mcp_text_result,
    handle_mcp_request,
)
from .sec_http import SecHttpClient, _SSL_CTX
from .standby_billing import FILING_EVENT, StandbyBilling

MAX_HTTP_BODY_BYTES = 1 * 1024 * 1024
BATCH_MAX_FILINGS = 500
DEFAULT_SEEN_KVS_NAME = "sec-form-d-seen-filings"
SEEN_ACCESSIONS_KEY = "SEEN_ACCESSIONS.json"
MAX_STORED_SEEN_ACCESSIONS = 20_000


def _supports_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == kwarg_name or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _extract_pricing_state(actor: Any) -> tuple[bool | None, set[str], dict[str, Decimal], Decimal | None, set[str]]:
    """Inspect active pricing & max_total_charge_usd via Actor.get_charging_manager().get_pricing_info()."""
    env_max: Decimal | None = None
    raw_env_max = (os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD") or "").strip()
    if raw_env_max:
        try:
            parsed_env = Decimal(raw_env_max)
            if parsed_env.is_finite() and parsed_env >= 0:
                env_max = parsed_env
        except InvalidOperation:
            env_max = None

    get_cm = getattr(actor, "get_charging_manager", None)
    if not callable(get_cm):
        return None, set(), {}, env_max, set()
    try:
        cm = get_cm()
        get_info = getattr(cm, "get_pricing_info", None)
        if not callable(get_info):
            return None, set(), {}, env_max, set()
        pricing_info = get_info()
    except Exception:
        return None, set(), {}, env_max, set()

    if pricing_info is None:
        return None, set(), {}, env_max, set()

    if isinstance(pricing_info, Mapping):
        raw_is_ppe = pricing_info.get("is_pay_per_event")
        if raw_is_ppe is None and "pricingModel" in pricing_info:
            raw_is_ppe = pricing_info.get("pricingModel") == "PAY_PER_EVENT"
        elif raw_is_ppe is None and "pricing_model" in pricing_info:
            raw_is_ppe = pricing_info.get("pricing_model") == "PAY_PER_EVENT"
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = pricing_info.get("per_event_prices")
        if not isinstance(events_map, Mapping):
            ppe_block = pricing_info.get("pricingPerEvent") or pricing_info.get("pricing_per_event")
            if isinstance(ppe_block, Mapping):
                events_map = ppe_block.get("actorChargeEvents") or ppe_block.get("actor_charge_events")
        raw_max = pricing_info.get("max_total_charge_usd")
    else:
        raw_is_ppe = getattr(pricing_info, "is_pay_per_event", None)
        if not isinstance(raw_is_ppe, bool):
            pm = getattr(pricing_info, "pricing_model", None)
            raw_is_ppe = (pm == "PAY_PER_EVENT") if isinstance(pm, str) else None
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = getattr(pricing_info, "per_event_prices", None)
        if not isinstance(events_map, Mapping):
            ppe_block = getattr(pricing_info, "pricing_per_event", None)
            events_map = getattr(ppe_block, "actor_charge_events", None) if ppe_block is not None else None
        raw_max = getattr(pricing_info, "max_total_charge_usd", None)

    max_usd = env_max
    if isinstance(raw_max, Decimal) and raw_max.is_finite():
        max_usd = raw_max if max_usd is None else min(max_usd, raw_max)
    elif isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool):
        d_raw = Decimal(str(raw_max))
        if d_raw.is_finite():
            max_usd = d_raw if max_usd is None else min(max_usd, d_raw)

    configured_events: set[str] = set()
    event_prices: dict[str, Decimal] = {}
    tier_priced_events: set[str] = set()
    raw_cm_tier = getattr(cm, "_tier_priced_events", None) or set()
    if not isinstance(raw_cm_tier, (str, bytes)):
        try:
            tier_priced_events.update(ev for ev in raw_cm_tier if isinstance(ev, str) and ev)
        except TypeError:
            pass

    if isinstance(events_map, Mapping):
        for name, val in events_map.items():
            if isinstance(name, str) and val is not None:
                configured_events.add(name)
                if isinstance(val, Decimal) and val.is_finite():
                    event_prices[name] = val
                elif isinstance(val, (int, float)) and not isinstance(val, bool):
                    d_val = Decimal(str(val))
                    if d_val.is_finite():
                        event_prices[name] = d_val
                elif isinstance(val, Mapping):
                    raw_ev_price = val.get("eventPriceUsd")
                    if raw_ev_price is None:
                        raw_ev_price = val.get("event_price_usd")
                    if raw_ev_price is not None and not isinstance(raw_ev_price, bool):
                        try:
                            d_val = Decimal(str(raw_ev_price))
                            if d_val.is_finite():
                                event_prices[name] = d_val
                        except InvalidOperation:
                            pass
                    tiered_block = val.get("eventTieredPricingUsd")
                    if tiered_block is None:
                        tiered_block = val.get("event_tiered_pricing_usd")
                    if isinstance(tiered_block, Mapping) and tiered_block:
                        tier_priced_events.add(name)
                else:
                    raw_ev_price = getattr(val, "event_price_usd", None)
                    if raw_ev_price is None:
                        raw_ev_price = getattr(val, "eventPriceUsd", None)
                    if raw_ev_price is not None and not isinstance(raw_ev_price, bool):
                        try:
                            d_val = Decimal(str(raw_ev_price))
                            if d_val.is_finite():
                                event_prices[name] = d_val
                        except (InvalidOperation, ValueError):
                            pass
                    tiered_block = getattr(val, "event_tiered_pricing_usd", None)
                    if tiered_block is None:
                        tiered_block = getattr(val, "eventTieredPricingUsd", None)
                    if isinstance(tiered_block, Mapping) and tiered_block:
                        tier_priced_events.add(name)

    configured_events.update(tier_priced_events)
    return is_ppe, configured_events, event_prices, max_usd, tier_priced_events


def _parse_charge_result(charge_res: Any, *, requested_count: int) -> tuple[int, bool]:
    if charge_res is None:
        return requested_count, False
    if isinstance(charge_res, Mapping):
        raw_count = charge_res.get("charged_count", 0)
        raw_limit = charge_res.get("event_charge_limit_reached", False)
    else:
        raw_count = getattr(charge_res, "charged_count", 0)
        raw_limit = getattr(charge_res, "event_charge_limit_reached", False)
    try:
        charged_count = max(0, min(requested_count, int(raw_count)))
    except (TypeError, ValueError):
        charged_count = 0
    return charged_count, bool(raw_limit)


async def _write_default_kv(
    actor_obj: Any,
    default_kvs: Any,
    key: str,
    value: str,
    content_type: str,
) -> None:
    set_fn = getattr(actor_obj, "set_value", None)
    if callable(set_fn):
        if _supports_kwarg(set_fn, "content_type"):
            await set_fn(key, value, content_type=content_type)
        else:
            await set_fn(key, value)
        return
    if default_kvs is not None:
        kvs_set = getattr(default_kvs, "set_value", None)
        if callable(kvs_set):
            if _supports_kwarg(kvs_set, "content_type"):
                await kvs_set(key, value, content_type=content_type)
            else:
                await kvs_set(key, value)


async def _kv_get_json(kvs: Any, key: str) -> Any:
    if kvs is None:
        return None
    get_fn = getattr(kvs, "get_value", None)
    if not callable(get_fn):
        return None
    raw = get_fn(key)
    if inspect.isawaitable(raw):
        raw = await raw
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    return raw


async def _kv_set_json(kvs: Any, key: str, value: Any) -> None:
    if kvs is None:
        return
    set_fn = getattr(kvs, "set_value", None)
    if not callable(set_fn):
        return
    if _supports_kwarg(set_fn, "content_type"):
        res = set_fn(key, value, content_type="application/json; charset=utf-8")
    else:
        res = set_fn(key, value)
    if inspect.isawaitable(res):
        await res


def _actor_deadline_monotonic(safety_secs: float = 25.0) -> float | None:
    raw = os.environ.get("ACTOR_TIMEOUT_AT")
    if not raw:
        return None
    try:
        timeout_at = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if timeout_at.tzinfo is None:
            timeout_at = timeout_at.replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    remaining = (timeout_at - datetime.now(timezone.utc)).total_seconds() - safety_secs
    return time.monotonic() + max(0.0, remaining)


def _is_at_home() -> bool:
    return (os.environ.get("APIFY_IS_AT_HOME") or "").strip().lower() in ("1", "true", "yes")


def _is_standby_handler_context(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin:
        return env_origin == "STANDBY"
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin in ("STANDBY", "")


def _is_standby_mode(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin == "STANDBY":
        return True
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin == "STANDBY"


def _standby_port(actor_obj: Any) -> int:
    raw_port = (os.environ.get("ACTOR_WEB_SERVER_PORT") or "").strip()
    if raw_port.isdigit():
        return int(raw_port)
    cfg = getattr(actor_obj, "configuration", None)
    cfg_port = getattr(cfg, "web_server_port", None)
    if isinstance(cfg_port, int) and cfg_port > 0:
        return cfg_port
    return 4321


def _normalize_tenancy(deployment: Any) -> str:
    txt = str(deployment or "").strip().upper()
    for label in ("MULTI_TENANT", "SINGLE_TENANT"):
        if txt.startswith(label):
            return label
    return "UNKNOWN"


def _fetch_run_tenancy() -> str:
    run_id = (os.environ.get("ACTOR_RUN_ID") or "").strip()
    token = (os.environ.get("APIFY_TOKEN") or "").strip()
    if not run_id or not token:
        return "UNKNOWN"
    base = (os.environ.get("APIFY_API_PUBLIC_BASE_URL") or "https://api.apify.com").strip().rstrip("/")
    req = urllib.request.Request(
        f"{base}/v2/actor-runs/{urllib.parse.quote(run_id, safe='')}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=_SSL_CTX) as resp:  # noqa: S310
            doc = json.loads(resp.read().decode("utf-8", errors="replace"))
        standby = ((doc or {}).get("data") or {}).get("standby")
        return _normalize_tenancy(standby.get("deployment") if isinstance(standby, Mapping) else "")
    except Exception:  # noqa: BLE001
        return "UNKNOWN"


class _TenancyProbe:
    """Resolve run tenancy OFF the request path so /health stays O(1)."""

    def __init__(
        self,
        fetcher: Callable[[], str] | None = None,
        *,
        retry_secs: float = 20.0,
        initial_value: str = "UNKNOWN",
    ) -> None:
        self._fetcher = fetcher or _fetch_run_tenancy
        self._retry_secs = retry_secs
        self._value = _normalize_tenancy(initial_value)
        self._last_attempt = float("-inf")
        self._inflight = False
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        try:
            value = _normalize_tenancy(self._fetcher())
        except Exception:  # noqa: BLE001
            value = "UNKNOWN"
        with self._lock:
            if value != "UNKNOWN":
                self._value = value
            self._inflight = False

    def get(self) -> str:
        with self._lock:
            if self._value != "UNKNOWN":
                return self._value
            now = time.monotonic()
            if self._inflight or now - self._last_attempt < self._retry_secs:
                return self._value
            self._inflight = True
            self._last_attempt = now
        threading.Thread(target=self._refresh, name="tenancy-probe", daemon=True).start()
        return "UNKNOWN"


def build_standby_http_server(
    actor_obj: Any,
    *,
    host: str = "0.0.0.0",
    port: int = 4321,
    client: SecHttpClient | None = None,
    loop: asyncio.AbstractEventLoop | None = None,
    tenancy_probe: _TenancyProbe | None = None,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer serving readiness probes and stateless /mcp Streamable HTTP."""
    shared_client = client or SecHttpClient()
    is_ppe, configured_events, event_prices, max_total_charge_usd, tier_priced_events = _extract_pricing_state(
        actor_obj
    )
    if tenancy_probe is not None:
        probe = tenancy_probe
    else:
        cm = None
        get_cm = getattr(actor_obj, "get_charging_manager", None)
        if callable(get_cm):
            try:
                cm = get_cm()
            except Exception:  # noqa: BLE001
                cm = None
        initial_tenancy = "MULTI_TENANT" if getattr(cm, "is_multi_tenant", None) is True else "UNKNOWN"
        probe = _TenancyProbe(initial_value=initial_tenancy)
    billing = StandbyBilling(
        actor_obj,
        loop,
        required=hasattr(actor_obj, "charge") and is_ppe is True,
        configured_events=configured_events,
        event_prices=event_prices,
        max_total_charge_usd=max_total_charge_usd,
        tier_priced_events=tier_priced_events,
        tenancy_getter=probe.get,
    )
    tools_semaphore = threading.BoundedSemaphore(4)

    class _StandbyMCPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def handle_one_request(self) -> None:
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
                self.close_connection = True

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            data: bytes,
            *,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if data:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if "x-apify-container-server-readiness-probe" in {k.lower(): v for k, v in self.headers.items()}:
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok")
                return
            if path in ("/", "/health", "/healthz"):
                health = {
                    "status": "ok",
                    "mcp_path": "/mcp",
                    "billing_ready": bool(billing.is_ready()),
                    "billing_required": bool(billing.required),
                    "required": bool(billing.required),
                    "tenancy": probe.get(),
                }
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(health).encode("utf-8"))
                return
            if path == "/mcp":
                self._send_bytes(405, "application/json; charset=utf-8", b'{"error":"Method Not Allowed: POST /mcp"}')
                return
            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_bytes(204, "text/plain; charset=utf-8", b"")

        def do_POST(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if path not in ("/mcp", "/"):
                self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')
                return

            try:
                content_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Invalid Content-Length"}')
                return
            if content_len < 0 or content_len > MAX_HTTP_BODY_BYTES:
                self._send_bytes(413, "application/json; charset=utf-8", b'{"error":"Payload Too Large"}')
                return

            raw = self.rfile.read(content_len) if content_len > 0 else b""
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            if isinstance(req_obj, list):
                err = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: batches unsupported"}}
                )
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            is_tools_call = isinstance(req_obj, dict) and req_obj.get("method") == "tools/call"
            if not is_tools_call:
                resp_obj = handle_mcp_request(req_obj, client=shared_client, billing=None)
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
                return

            if not tools_semaphore.acquire(blocking=False):
                busy_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_obj.get("id"),
                        "error": {"code": -32000, "message": "Server busy: concurrency limit (4) reached"},
                    }
                ).encode("utf-8")
                self._send_bytes(
                    503,
                    "application/json; charset=utf-8",
                    busy_body,
                    extra_headers={"Retry-After": "2"},
                )
                return

            try:
                session = None
                if "id" in req_obj:
                    params = req_obj.get("params")
                    tname = str(params.get("name") or "") if isinstance(params, dict) else ""
                    if tname == TOOL_NAME:
                        if _is_at_home() and _is_standby_handler_context(actor_obj) and (
                            is_ppe is not True or not billing.is_ready()
                        ):
                            misconfigured = {
                                "error": "billing_misconfigured",
                                "message": "Pay-per-event billing is not properly configured for this Standby run; no data was fetched or delivered.",
                            }
                            body = json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_obj.get("id"),
                                    "result": _mcp_text_result(misconfigured, is_error=True),
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            self._send_bytes(200, "application/json; charset=utf-8", body)
                            return

                        if billing.required or billing.is_multi_tenant:
                            actor_request_id = (self.headers.get("X-Actor-Request-ID") or "").strip()
                            if not actor_request_id:
                                refusal = {
                                    "error": "missing_request_id",
                                    "message": "This pay-per-event tool requires the X-Actor-Request-ID header; no data was fetched or charged.",
                                }
                                body = json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_obj.get("id"),
                                        "result": _mcp_text_result(refusal, is_error=True),
                                    },
                                    ensure_ascii=False,
                                ).encode("utf-8")
                                self._send_bytes(200, "application/json; charset=utf-8", body)
                                return
                            session = billing.session(actor_request_id)

                resp_obj = handle_mcp_request(req_obj, client=shared_client, billing=session)
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
            finally:
                tools_semaphore.release()

    server = ThreadingHTTPServer((host, port), _StandbyMCPHandler)
    server.daemon_threads = True
    return server


async def _run_standby_session(
    actor_obj: Any,
    *,
    client: SecHttpClient | None = None,
) -> None:
    port = _standby_port(actor_obj)
    loop = asyncio.get_running_loop()
    server = build_standby_http_server(
        actor_obj,
        host="0.0.0.0",
        port=port,
        client=client,
        loop=loop,
    )
    log = getattr(actor_obj, "log", None)
    if log and hasattr(log, "info"):
        log.info(f"Starting Standby MCP Streamable HTTP server on 0.0.0.0:{port} (/mcp)")

    stop_event = asyncio.Event()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        await stop_event.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _render_funding_report_md(diagnostics: dict[str, Any], filings: list[dict[str, Any]]) -> str:
    totals = diagnostics.get("totals") or {}
    lines = [
        "# SEC EDGAR Form D Startup Funding Leads & Signals Report",
        "",
        f"- **Generated At:** `{diagnostics.get('generated_at')}`",
        f"- **Date Window:** `{diagnostics.get('date_window', {}).get('start_date')}` to `{diagnostics.get('date_window', {}).get('end_date')}`",
        f"- **EFTS Hits Scanned:** `{totals.get('efts_hits_scanned', 0)}` (Early 3C/SPV Filtered: `{totals.get('early_filtered_3c_spv', 0)}`)",
        f"- **Filings Delivered ($0.0025 FREE / tiered):** `{totals.get('filings_delivered', 0)}` (Charged: `{totals.get('charged_count', 0)}`)",
        "",
        "| Accession | Type | Entity | Brand Name | State | Industry | Offering (USD) | Sold (USD) | SAFE | Residential Redacted |",
        "|---|---|---|---|---|---|---:|---:|---|---|",
    ]
    for f in filings[:50]:
        off = f.get("total_offering_amount_usd")
        off_str = "Indefinite" if f.get("is_indefinite_offering") and off is None else (str(off) if off is not None else "-")
        sold = f.get("total_amount_sold_usd")
        sold_str = str(sold) if sold is not None else "-"
        lines.append(
            f"| {f.get('accession_number')} | {f.get('submission_type')} | {f.get('entity_name')} | "
            f"{f.get('clean_brand_name')} | {f.get('issuer_state') or '-'} | {f.get('industry_group') or '-'} | "
            f"{off_str} | {sold_str} | {f.get('is_safe_round', False)} | {f.get('residential_hq_redacted', False)} |"
        )
    lines.append("")
    lines.append(
        "> *Privacy & Billing Notice: Related-person street1/street2/zipCode are strictly dropped; residential HQs "
        "matching a related person redact both issuer_street and issuer_phone. Zero matched filings incur $0.00.*"
    )
    return "\n".join(lines) + "\n"


async def _run_actor_session(
    actor_obj: Any,
    *,
    client: SecHttpClient | None = None,
) -> dict[str, Any] | None:
    if _is_standby_mode(actor_obj):
        await _run_standby_session(actor_obj, client=client)
        return None

    actor_input: dict[str, Any] = await actor_obj.get_input() or {}
    raw_days = actor_input.get("daysBack")
    days_back = DEFAULT_DAYS_BACK if (raw_days is None or isinstance(raw_days, bool)) else int(raw_days)
    days_back = max(1, min(365, days_back))
    raw_max = actor_input.get("maxFilings")
    max_filings = 25 if (raw_max is None or isinstance(raw_max, bool)) else int(raw_max)
    max_filings = max(1, min(BATCH_MAX_FILINGS, max_filings))
    operating_only = bool(actor_input.get("operatingCompaniesOnly", True))
    states = actor_input.get("states")
    cik = actor_input.get("cik")
    query = actor_input.get("query")
    security_types = actor_input.get("securityTypes")
    raw_min_usd = actor_input.get("minOfferingUsd")
    min_offering_usd = (
        float(raw_min_usd)
        if isinstance(raw_min_usd, (int, float))
        and not isinstance(raw_min_usd, bool)
        and math.isfinite(float(raw_min_usd))
        and float(raw_min_usd) >= 0
        else None
    )
    only_new_filings = bool(actor_input.get("onlyNewFilings", False))
    kv_store_name = str(actor_input.get("kvStoreName") or DEFAULT_SEEN_KVS_NAME).strip() or DEFAULT_SEEN_KVS_NAME
    custom_ua = actor_input.get("userAgent")

    default_kvs = None
    if not callable(getattr(actor_obj, "set_value", None)):
        default_kvs = await actor_obj.open_key_value_store()

    seen_kvs = None
    seen_list: list[str] = []
    seen_set: set[str] = set()
    if only_new_filings and hasattr(actor_obj, "open_key_value_store"):
        seen_kvs = await actor_obj.open_key_value_store(name=kv_store_name)
        raw_seen = await _kv_get_json(seen_kvs, SEEN_ACCESSIONS_KEY)
        if isinstance(raw_seen, dict) and isinstance(raw_seen.get("accessions"), list):
            seen_list = [str(x) for x in raw_seen["accessions"] if isinstance(x, str) and x]
            seen_set = set(seen_list)

    http_client = client or SecHttpClient(user_agent=custom_ua if isinstance(custom_ua, str) else None)
    run_deadline = _actor_deadline_monotonic()

    is_ppe, configured_events, _event_prices, _max_total, _tier_priced_events = _extract_pricing_state(actor_obj)
    charging_enabled = hasattr(actor_obj, "charge") and (is_ppe is not False)
    charge_filing_event = (not configured_events) or (FILING_EVENT in configured_events)

    loop = asyncio.get_running_loop()
    res = await loop.run_in_executor(
        None,
        lambda: extract_form_d_filings(
            days_back=days_back,
            max_filings=max_filings,
            operating_companies_only=operating_only,
            states=states,
            cik=cik,
            query=query,
            security_types=security_types,
            min_offering_usd=min_offering_usd,
            seen_accessions=seen_set,
            http_client=http_client,
            max_workers=DEFAULT_MAX_WORKERS,
            outer_deadline=run_deadline,
        ),
    )

    settled = [dict(f) for f in res.filings]
    billable_indices = [idx for idx, rec in enumerate(settled) if rec.get("status") == "extracted"]
    m_billable = len(billable_indices)

    if m_billable > 0 and charging_enabled and charge_filing_event:
        charge_res = await actor_obj.charge(event_name=FILING_EVENT, count=m_billable)
        charged_count, _limit_reached = _parse_charge_result(charge_res, requested_count=m_billable)
        for rank, idx in enumerate(billable_indices):
            if rank < charged_count:
                settled[idx]["charged"] = True
                settled[idx]["charge_limit_reached"] = False
            else:
                settled[idx] = redact_filing_for_charge_limit(settled[idx])
    else:
        for rec in settled:
            rec["charged"] = False
            rec["charge_limit_reached"] = False

    if settled:
        await actor_obj.push_data(settled)

    if only_new_filings and seen_kvs is not None and settled:
        newly_seen = [
            str(r["accession_number"])
            for r in settled
            if r.get("accession_number") and r.get("status") == "extracted"
        ]
        if newly_seen:
            merged_seen = seen_list + [a for a in newly_seen if a not in seen_set]
            if len(merged_seen) > MAX_STORED_SEEN_ACCESSIONS:
                merged_seen = merged_seen[-MAX_STORED_SEEN_ACCESSIONS:]
            await _kv_set_json(
                seen_kvs,
                SEEN_ACCESSIONS_KEY,
                {
                    "schema_version": "1.0",
                    "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "accessions": merged_seen,
                },
            )

    diagnostics_doc = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "date_window": res.date_window,
        "operating_companies_only": operating_only,
        "only_new_filings": only_new_filings,
        "totals": {
            "efts_total_hits": res.stats.efts_total_hits,
            "efts_hits_scanned": res.stats.efts_hits_scanned,
            "skipped_seen_accessions": res.stats.skipped_seen_accessions,
            "early_filtered_3c_spv": res.stats.early_filtered_3c_spv,
            "xml_fetch_attempted": res.stats.xml_fetch_attempted,
            "xml_fetch_errors": res.stats.xml_fetch_errors,
            "post_xml_filtered_spv_re": res.stats.post_xml_filtered_spv_re,
            "post_xml_filtered_criteria": res.stats.post_xml_filtered_criteria,
            "filings_delivered": len(settled),
            "charged_count": sum(1 for r in settled if r.get("charged") is True),
            "charge_limit_reached_count": sum(1 for r in settled if r.get("status") == "charge_limit_reached"),
            "safe_rounds_count": sum(1 for r in settled if r.get("is_safe_round") is True),
            "amendments_processed": res.stats.amendments_processed,
            "amendments_delta_resolved": res.stats.amendments_delta_resolved,
            "residential_redacted_count": sum(1 for r in settled if r.get("residential_hq_redacted") is True),
            "elapsed_secs": res.stats.elapsed_secs,
        },
        "filter_reasons": res.stats.filter_reasons,
    }
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "RUN_DIAGNOSTICS.json",
        json.dumps(diagnostics_doc, indent=2, ensure_ascii=False),
        "application/json; charset=utf-8",
    )
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "FUNDING_REPORT.md",
        _render_funding_report_md(diagnostics_doc, settled),
        "text/markdown; charset=utf-8",
    )
    return diagnostics_doc


async def run_apify_actor(
    *,
    actor: Any | None = None,
    client: SecHttpClient | None = None,
) -> dict[str, Any] | None:
    if actor is None:
        from apify import Actor as _default_actor  # type: ignore[import-not-found]

        async with _default_actor:
            return await _run_actor_session(_default_actor, client=client)

    if hasattr(actor, "__aenter__"):
        async with actor:
            return await _run_actor_session(actor, client=client)
    return await _run_actor_session(actor, client=client)


def run_local_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Free 0-credit local CLI for SEC EDGAR Form D Startup Funding Leads & Signals MCP"
    )
    parser.add_argument("--days-back", type=int, default=DEFAULT_DAYS_BACK)
    parser.add_argument("--max-filings", type=int, default=DEFAULT_MAX_FILINGS)
    parser.add_argument("--all-filings", action="store_true", help="Include 3C funds, SPVs, and Real Estate")
    parser.add_argument("--states", nargs="*", default=None, help="US state codes (e.g. CA NY)")
    parser.add_argument("--cik", default=None)
    parser.add_argument("--query", default=None)
    parser.add_argument("--security-types", nargs="*", default=None, help="Filter by equity, debt, option_warrant, safe")
    parser.add_argument("--min-offering-usd", type=float, default=None)
    parser.add_argument("--user-agent", default=None)
    parser.add_argument("--standby", action="store_true", help="Run local Standby HTTP MCP server")
    parser.add_argument("--port", type=int, default=4321)
    args = parser.parse_args(argv)

    if args.standby:
        class _LocalActor:
            pass

        srv = build_standby_http_server(_LocalActor(), host="127.0.0.1", port=args.port)
        print(f"Standby MCP listening on http://127.0.0.1:{args.port}/mcp", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
            srv.server_close()
        return 0

    http_client = SecHttpClient(user_agent=args.user_agent)
    res = extract_form_d_filings(
        days_back=args.days_back,
        max_filings=args.max_filings,
        operating_companies_only=not args.all_filings,
        states=args.states,
        cik=args.cik,
        query=args.query,
        security_types=args.security_types,
        min_offering_usd=args.min_offering_usd,
        http_client=http_client,
    )
    print(
        json.dumps(
            {
                "filings": res.filings,
                "items_count": len(res.filings),
                "date_window": res.date_window,
                "elapsed_secs": res.stats.elapsed_secs,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        import apify  # noqa: F401

        run_as_actor = len(sys.argv) <= 1 and (
            os.environ.get("APIFY_IS_AT_HOME") == "1"
            or (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper() == "STANDBY"
            or bool(os.environ.get("APIFY_LOCAL_STORAGE_DIR"))
            or bool(os.environ.get("ACTOR_TEST_PAY_PER_EVENT"))
        )
        if run_as_actor:
            asyncio.run(run_apify_actor())
        else:
            raise SystemExit(run_local_cli())
    except ImportError:
        raise SystemExit(run_local_cli())
