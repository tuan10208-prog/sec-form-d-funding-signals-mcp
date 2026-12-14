#!/usr/bin/env python3
"""JSON-RPC 2.0 MCP Server (Stdio + shared stateless handler for Apify Standby Streamable HTTP).

Exposes ONLY 1 tool (`extract_sec_form_d_filings`), capped at 1..25 filings/call with zero KVS/Dataset access.
"""

from __future__ import annotations

import json
import math
import os
import sys
import time
from typing import Any

if __package__ in (None, ""):
    _pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _pkg_root not in sys.path:
        sys.path.insert(0, _pkg_root)
    __package__ = "src"

from . import __version__
from .edgar_client import VALID_SECURITY_TYPES, extract_form_d_filings
from .sec_http import SecHttpClient, SecHttpError, SecUserAgentError
from .standby_billing import BillingError, BillingSession, settle_filing_results

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
STANDBY_MAX_FILINGS_PER_CALL = 25
DEFAULT_DAYS_BACK = 14
DEFAULT_MAX_FILINGS = 5
MCP_TIME_BUDGET_SECS = 45.0

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "extract_sec_form_d_filings",
        "description": (
            "Search live SEC EDGAR Form D & D/A filings via pure HTTP (256MB RAM, IPv4-first): pushes state/CIK/query "
            "filters down to EFTS, filters out 3C pooled funds, SPVs, and real estate entities when "
            "operatingCompaniesOnly=true, handles 'Indefinite' amounts cleanly, detects YC SAFE rounds, computes D/A "
            "raise deltas against previous accessions, redacts founder residential apartment/phone PII, and outputs "
            "clean_brand_name ready for Actor #5 (b2b-domain-lead-enricher-mcp) and Actor #2 (ats-hiring-signals-mcp). "
            "Zero matching filings incur $0.00."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "daysBack": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 365,
                    "default": DEFAULT_DAYS_BACK,
                    "description": "Lookback window in UTC calendar days (default 14 to span US weekends/holidays).",
                },
                "maxFilings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": STANDBY_MAX_FILINGS_PER_CALL,
                    "default": DEFAULT_MAX_FILINGS,
                    "description": "Maximum matched filings returned per Standby MCP call (1..25).",
                },
                "operatingCompaniesOnly": {
                    "type": "boolean",
                    "default": True,
                    "description": "Default true: filters out 3C* funds, SPV/Series/Feeder entities, and real estate.",
                },
                "states": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional US state codes pushed down to EFTS locationCodes (e.g. ['CA', 'NY']).",
                },
                "cik": {
                    "type": "string",
                    "description": "Optional SEC CIK pushed down to EFTS ciks filter.",
                },
                "query": {
                    "type": "string",
                    "description": "Optional company name or keyword query pushed down to EFTS q parameter.",
                },
                "securityTypes": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["equity", "debt", "option_warrant", "safe"]},
                    "description": "Optional filter keeping filings matching equity, debt, option_warrant, or safe.",
                },
                "minOfferingUsd": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Optional minimum totalOfferingAmount (or totalAmountSold for Indefinite rounds).",
                },
            },
        },
    }
]

TOOL_NAME = MCP_TOOLS[0]["name"]


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _ok_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": is_error,
    }


def _parse_int_arg(args: dict[str, Any], key: str, default: int, *, min_val: int, max_val: int) -> int:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise _RpcError(-32602, f"Invalid argument {key}: expected integer in [{min_val}, {max_val}]")
    if raw < min_val or raw > max_val:
        raise _RpcError(-32602, f"Invalid argument {key}: must be in [{min_val}, {max_val}], got {raw}")
    return raw


def _parse_bool_arg(args: dict[str, Any], key: str, default: bool) -> bool:
    raw = args.get(key)
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise _RpcError(-32602, f"Invalid argument {key}: expected boolean")
    return raw


def _parse_str_list_arg(args: dict[str, Any], key: str) -> list[str] | None:
    raw = args.get(key)
    if raw is None:
        return None
    if isinstance(raw, str):
        items = [s.strip() for s in raw.split(",") if s.strip()]
        return items or None
    if not isinstance(raw, list):
        raise _RpcError(-32602, f"Invalid argument {key}: expected array of strings")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise _RpcError(-32602, f"Invalid argument {key}: every entry must be a non-empty string")
        out.append(item.strip())
    return out or None


def _call_extract_sec_form_d_filings(
    args: dict[str, Any],
    http_client: SecHttpClient,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    if args.get("onlyNewFilings") is True:
        raise _RpcError(
            -32602,
            "Invalid argument onlyNewFilings: Named KV Store deduplication is supported only in Single-Tenant batch mode, not stateless Multi-Tenant Standby /mcp.",
        )

    days_back = _parse_int_arg(args, "daysBack", DEFAULT_DAYS_BACK, min_val=1, max_val=365)
    max_filings = _parse_int_arg(args, "maxFilings", DEFAULT_MAX_FILINGS, min_val=1, max_val=STANDBY_MAX_FILINGS_PER_CALL)
    operating_only = _parse_bool_arg(args, "operatingCompaniesOnly", True)
    states = _parse_str_list_arg(args, "states")
    security_types = _parse_str_list_arg(args, "securityTypes")
    if security_types:
        bad_types = [s for s in security_types if s.lower().replace("-", "_") not in VALID_SECURITY_TYPES]
        if bad_types:
            raise _RpcError(-32602, f"Invalid securityTypes {bad_types!r}; allowed: equity, debt, option_warrant, safe")

    raw_cik = args.get("cik")
    if raw_cik is not None and not isinstance(raw_cik, str):
        raise _RpcError(-32602, "Invalid argument cik: expected string")
    cik = raw_cik.strip() if isinstance(raw_cik, str) and raw_cik.strip() else None

    raw_query = args.get("query")
    if raw_query is not None and not isinstance(raw_query, str):
        raise _RpcError(-32602, "Invalid argument query: expected string")
    query = raw_query.strip() if isinstance(raw_query, str) and raw_query.strip() else None

    raw_min_usd = args.get("minOfferingUsd")
    min_offering_usd: float | None = None
    if raw_min_usd is not None:
        if (
            isinstance(raw_min_usd, bool)
            or not isinstance(raw_min_usd, (int, float))
            or not math.isfinite(float(raw_min_usd))
            or float(raw_min_usd) < 0
        ):
            raise _RpcError(-32602, "Invalid argument minOfferingUsd: expected finite number >= 0")
        min_offering_usd = float(raw_min_usd)

    deadline = time.monotonic() + MCP_TIME_BUDGET_SECS
    try:
        res = extract_form_d_filings(
            days_back=days_back,
            max_filings=max_filings,
            operating_companies_only=operating_only,
            states=states,
            cik=cik,
            query=query,
            security_types=security_types,
            min_offering_usd=min_offering_usd,
            http_client=http_client,
            max_workers=4,
            outer_deadline=deadline,
        )
    except SecUserAgentError as exc:
        raise _RpcError(-32602, str(exc)) from exc
    except SecHttpError as exc:
        return _text_result(
            {
                "status": "sec_http_error",
                "error": str(exc),
                "filings": [],
                "items_count": 0,
            },
            is_error=True,
        )

    try:
        settled_filings, charge_limit_reached = settle_filing_results(res.filings, billing)
    except BillingError as exc:
        return _text_result(
            {
                "status": "billing_error",
                "error": exc.code,
                "error_detail": str(exc),
                "filings": [],
                "items_count": 0,
            },
            is_error=True,
        )

    summary = {
        "date_window": res.date_window,
        "operating_companies_only": operating_only,
        "efts_total_hits": res.stats.efts_total_hits,
        "efts_hits_scanned": res.stats.efts_hits_scanned,
        "early_filtered_3c_spv": res.stats.early_filtered_3c_spv,
        "xml_fetch_attempted": res.stats.xml_fetch_attempted,
        "post_xml_filtered_spv_re": res.stats.post_xml_filtered_spv_re,
        "post_xml_filtered_criteria": res.stats.post_xml_filtered_criteria,
        "returned": len(settled_filings),
        "charged_count": sum(1 for f in settled_filings if f.get("charged") is True),
        "safe_rounds_count": sum(1 for f in settled_filings if f.get("is_safe_round") is True),
        "amendments_count": sum(1 for f in settled_filings if f.get("is_amendment") is True),
        "residential_redacted_count": sum(1 for f in settled_filings if f.get("residential_hq_redacted") is True),
        "charge_limit_reached": charge_limit_reached,
        "elapsed_secs": res.stats.elapsed_secs,
    }
    payload: dict[str, Any] = {
        "filings": settled_filings,
        "items_count": len(settled_filings),
        "summary": summary,
        "b2b_workflow": {
            "pipeline": "Actor #6 (SEC Form D) -> Actor #5 (b2b-domain-lead-enricher-mcp) -> Actor #2 (ats-hiring-signals-mcp)",
            "instructions": (
                "Pass each filing's clean_brand_name to resolve its domain, enrich decision-maker contacts via "
                "aurelia-labs/b2b-domain-lead-enricher-mcp (enrich_b2b_domains), then monitor post-funding job openings "
                "via aurelia-labs/ats-hiring-signals-mcp."
            ),
        },
    }
    if charge_limit_reached:
        payload["charge_limit_reached"] = True
    if billing is not None:
        payload["billing"] = {"charge_limit_reached": charge_limit_reached}
    return _text_result(payload, is_error=False)


def _dispatch(
    method: str,
    params: Any,
    client: SecHttpClient | None,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    if method == "initialize":
        req_ver = params.get("protocolVersion") if isinstance(params, dict) else None
        proto_ver = req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS else "2024-11-05"
        return {
            "protocolVersion": proto_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sec-form-d-funding-signals-mcp", "version": __version__},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": MCP_TOOLS}
    if method == "tools/call":
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise _RpcError(-32602, "Invalid params: expected object")
        tname = params.get("name")
        if not isinstance(tname, str) or not tname:
            raise _RpcError(-32602, "Invalid params: missing tool name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise _RpcError(-32602, "Invalid params: arguments must be an object")
        if tname != TOOL_NAME:
            raise _RpcError(-32602, f"Unknown tool: {tname}")
        http_client = client or SecHttpClient()
        return _call_extract_sec_form_d_filings(args, http_client, billing)
    raise _RpcError(-32601, f"Method not found: {method}")


def handle_mcp_request(
    req: Any,
    *,
    client: SecHttpClient | None = None,
    billing: BillingSession | None = None,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC message; returns None for notifications (without `id`)."""
    if not isinstance(req, dict):
        return _error_response(None, -32600, "Invalid Request")
    if "id" not in req:
        return None
    req_id = req.get("id")
    method = req.get("method")

    try:
        if not isinstance(method, str) or not method:
            raise _RpcError(-32600, "Invalid Request: missing method")
        return _ok_response(req_id, _dispatch(method, req.get("params"), client, billing))
    except _RpcError as exc:
        return _error_response(req_id, exc.code, exc.message)
    except Exception as exc:  # noqa: BLE001
        return _error_response(req_id, -32603, f"Internal error: {type(exc).__name__}: {exc}")


def process_line(
    line: str,
    *,
    client: SecHttpClient | None = None,
) -> str | None:
    try:
        req = json.loads(line)
    except json.JSONDecodeError:
        return json.dumps(_error_response(None, -32700, "Parse error"))
    if isinstance(req, list):
        return json.dumps(_error_response(None, -32600, "Invalid Request: batches are not supported"))
    resp = handle_mcp_request(req, client=client)
    return None if resp is None else json.dumps(resp, ensure_ascii=False)


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")
    shared_client = SecHttpClient()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        out = process_line(line, client=shared_client)
        if out is not None:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
