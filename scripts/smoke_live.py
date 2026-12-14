#!/usr/bin/env python3
"""Live SEC EDGAR benchmark & smoke check writing measured metrics to evidence/smoke_live.json."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.edgar_client import extract_form_d_filings


def _peak_rss_mb() -> float:
    if sys.platform == "win32":
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        handle = k32.GetCurrentProcess()
        if k32.K32GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    try:
        import resource  # type: ignore[import-not-found]

        ru = resource.getrusage(resource.RUSAGE_SELF)
        div = (1024 * 1024) if sys.platform == "darwin" else 1024
        return round(ru.ru_maxrss / div, 2)
    except Exception:
        return 0.0


def _measure_stdio_cold_start() -> float:
    t0 = time.perf_counter()
    req_lines = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n'
    )
    proc = subprocess.run(
        [sys.executable, "-m", "src.mcp_server"],
        input=req_lines,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    elapsed = round(time.perf_counter() - t0, 3)
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 2:
        raise RuntimeError(f"Expected 2 JSON-RPC responses from stdio MCP, got {len(lines)}")
    return elapsed


def main() -> int:
    cold_start_secs = _measure_stdio_cold_start()

    # 1. Default startup smoke run (matches smoke_input.json / standby_policy.json)
    t_smoke = time.perf_counter()
    smoke_res = extract_form_d_filings(
        days_back=14,
        max_filings=5,
        operating_companies_only=True,
    )
    smoke_wall_secs = round(time.perf_counter() - t_smoke, 3)

    # 2. Larger 15-filing operating-company pull for benchmark throughput & filter rate
    t_batch = time.perf_counter()
    batch_res = extract_form_d_filings(
        days_back=14,
        max_filings=15,
        operating_companies_only=True,
    )
    batch_wall_secs = round(time.perf_counter() - t_batch, 3)

    peak_ram_mb = _peak_rss_mb()

    sample_rows: list[dict[str, Any]] = []
    for rec in smoke_res.filings:
        sample_rows.append(
            {
                "accession_number": rec.get("accession_number"),
                "submission_type": rec.get("submission_type"),
                "filed_date": rec.get("filed_date"),
                "entity_name": rec.get("entity_name"),
                "clean_brand_name": rec.get("clean_brand_name"),
                "issuer_state": rec.get("issuer_state"),
                "industry_group": rec.get("industry_group"),
                "security_types": rec.get("security_types"),
                "is_safe_round": rec.get("is_safe_round"),
                "is_indefinite_offering": rec.get("is_indefinite_offering"),
                "total_offering_amount_usd": rec.get("total_offering_amount_usd"),
                "total_amount_sold_usd": rec.get("total_amount_sold_usd"),
                "amount_sold_delta_usd": rec.get("amount_sold_delta_usd"),
                "residential_hq_redacted": rec.get("residential_hq_redacted"),
                "related_persons_count": len(rec.get("related_persons") or []),
            }
        )

    evidence = {
        "schema_version": "1.0",
        "stdio_cold_start_secs": cold_start_secs,
        "peak_ram_mb": peak_ram_mb,
        "smoke_5_filings": {
            "date_window": smoke_res.date_window,
            "wall_secs": smoke_wall_secs,
            "efts_total_hits": smoke_res.stats.efts_total_hits,
            "efts_hits_scanned": smoke_res.stats.efts_hits_scanned,
            "early_filtered_3c_spv": smoke_res.stats.early_filtered_3c_spv,
            "xml_fetch_attempted": smoke_res.stats.xml_fetch_attempted,
            "post_xml_filtered_spv_re": smoke_res.stats.post_xml_filtered_spv_re,
            "returned_count": len(smoke_res.filings),
            "sample_filings": sample_rows,
        },
        "batch_15_filings": {
            "date_window": batch_res.date_window,
            "wall_secs": batch_wall_secs,
            "efts_total_hits": batch_res.stats.efts_total_hits,
            "efts_hits_scanned": batch_res.stats.efts_hits_scanned,
            "early_filtered_3c_spv": batch_res.stats.early_filtered_3c_spv,
            "xml_fetch_attempted": batch_res.stats.xml_fetch_attempted,
            "post_xml_filtered_spv_re": batch_res.stats.post_xml_filtered_spv_re,
            "returned_count": len(batch_res.filings),
            "safe_rounds_count": sum(1 for r in batch_res.filings if r.get("is_safe_round")),
            "indefinite_count": sum(1 for r in batch_res.filings if r.get("is_indefinite_offering")),
            "amendments_count": sum(1 for r in batch_res.filings if r.get("is_amendment")),
            "residential_redacted_count": sum(1 for r in batch_res.filings if r.get("residential_hq_redacted")),
        },
    }

    out_path = ROOT / "evidence" / "smoke_live.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    return 0 if len(smoke_res.filings) > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
