#!/usr/bin/env python3
"""SEC EDGAR EFTS push-down search, Form D/A XML fetch with multi-CIK fallback, and D/A delta calculator."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import json
import threading
import time
from typing import Any
import urllib.parse

from .sec_http import SecHttpClient, SecHttpError, SecRateLimitError
from .sec_parser import (
    UnsafeXmlError,
    is_early_spv_or_fund_hit,
    is_excluded_operating_company,
    parse_form_d_xml,
)

EFTS_SEARCH_URL = "https://efts.sec.gov/LATEST/search-index"
SEC_ARCHIVES_BASE = "https://www.sec.gov/Archives/edgar/data"

EFTS_PAGE_SIZE = 100
MAX_EFTS_PAGES = 12
DEFAULT_MAX_WORKERS = 4
VALID_SECURITY_TYPES: frozenset[str] = frozenset({"equity", "debt", "option_warrant", "safe", "other", "pooled_investment_fund"})

_FETCH_CONCURRENCY_SEMAPHORE = threading.BoundedSemaphore(DEFAULT_MAX_WORKERS)


@dataclass
class ExtractionStats:
    """Counters and timings recorded during an extraction run."""

    efts_pages_fetched: int = 0
    efts_total_hits: int = 0
    efts_hits_scanned: int = 0
    skipped_seen_accessions: int = 0
    early_filtered_3c_spv: int = 0
    xml_fetch_attempted: int = 0
    xml_fetch_succeeded: int = 0
    xml_fetch_errors: int = 0
    post_xml_filtered_spv_re: int = 0
    post_xml_filtered_criteria: int = 0
    amendments_processed: int = 0
    amendments_delta_resolved: int = 0
    returned_count: int = 0
    elapsed_secs: float = 0.0
    filter_reasons: dict[str, int] = field(default_factory=dict)

    def bump_filter(self, reason: str | None) -> None:
        key = reason or "filtered"
        self.filter_reasons[key] = self.filter_reasons.get(key, 0) + 1


@dataclass
class ExtractionResult:
    """Result container returned by extract_form_d_filings."""

    filings: list[dict[str, Any]]
    stats: ExtractionStats
    date_window: dict[str, str]


def redact_filing_for_charge_limit(record: Mapping[str, Any]) -> dict[str, Any]:
    """Redact paid filing fields when ACTOR_MAX_TOTAL_CHARGE_USD / event budget is exhausted."""
    return {
        "accession_number": record.get("accession_number"),
        "submission_type": record.get("submission_type"),
        "filed_date": record.get("filed_date"),
        "cik": record.get("cik"),
        "entity_name": record.get("entity_name"),
        "clean_brand_name": record.get("clean_brand_name"),
        "status": "charge_limit_reached",
        "charged": False,
        "charge_limit_reached": True,
        "xml_url": None,
        "issuer_city": record.get("issuer_city"),
        "issuer_state": record.get("issuer_state"),
        "issuer_zip": None,
        "issuer_street": None,
        "issuer_phone": None,
        "residential_hq_redacted": bool(record.get("residential_hq_redacted", False)),
        "industry_group": record.get("industry_group"),
        "security_types": [],
        "is_safe_round": False,
        "total_offering_amount_usd": None,
        "total_amount_sold_usd": None,
        "total_remaining_usd": None,
        "is_indefinite_offering": False,
        "round_progress_pct": None,
        "amount_sold_delta_usd": None,
        "minimum_investment_usd": None,
        "sales_commissions_usd": None,
        "finders_fees_usd": None,
        "related_persons": [],
        "b2b_pipeline_next_steps": {},
    }


def _normalize_states(states: Iterable[str] | str | None) -> list[str]:
    if states is None:
        return []
    raw_items: list[str]
    if isinstance(states, str):
        raw_items = [p.strip() for p in states.split(",")]
    else:
        raw_items = [str(p).strip() for p in states]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        code = item.upper()
        if code and code not in seen:
            seen.add(code)
            out.append(code)
    return out


def _normalize_cik(cik: str | None) -> str:
    txt = str(cik or "").strip()
    if not txt:
        return ""
    digits = "".join(ch for ch in txt if ch.isdigit())
    if not digits:
        return ""
    return digits.zfill(10)


def _normalize_security_types(security_types: Iterable[str] | str | None) -> list[str]:
    if security_types is None:
        return []
    if isinstance(security_types, str):
        raw_items = [p.strip() for p in security_types.split(",")]
    else:
        raw_items = [str(p).strip() for p in security_types]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        norm = item.lower().replace("-", "_").replace(" ", "_")
        if norm in ("option", "warrant", "options", "warrants", "option/warrant"):
            norm = "option_warrant"
        if norm in VALID_SECURITY_TYPES and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def build_efts_search_url(
    *,
    start_date: date,
    end_date: date,
    offset: int = 0,
    states: Iterable[str] | str | None = None,
    cik: str | None = None,
    query: str | None = None,
) -> str:
    """Build SEC EFTS search-index URL pushing states (locationCodes), cik (ciks), and query (q) server-side."""
    params: list[tuple[str, str]] = [
        ("forms", "D"),
        ("dateRange", "custom"),
        ("startdt", start_date.isoformat()),
        ("enddt", end_date.isoformat()),
        ("from", str(max(0, int(offset)))),
    ]
    norm_states = _normalize_states(states)
    if norm_states:
        params.append(("locationCodes", ",".join(norm_states)))
    norm_cik = _normalize_cik(cik)
    if norm_cik:
        params.append(("ciks", norm_cik))
    clean_query = " ".join(str(query or "").split()).strip()
    if clean_query:
        params.append(("q", clean_query))
    return f"{EFTS_SEARCH_URL}?{urllib.parse.urlencode(params)}"


def build_xml_candidate_urls(
    ciks: Iterable[Any],
    accession_number: str,
    doc_name: str = "primary_doc.xml",
) -> list[str]:
    """Construct primary and fallback SEC Archives XML URLs ordered by _source.ciks[0], then ciks[1:]."""
    adsh_nodash = str(accession_number or "").replace("-", "").strip()
    if not adsh_nodash or not adsh_nodash.isdigit():
        return []
    clean_doc = str(doc_name or "primary_doc.xml").strip().lstrip("/") or "primary_doc.xml"
    if "/" in clean_doc or "\\" in clean_doc or ".." in clean_doc:
        return []
    urls: list[str] = []
    seen_ciks: set[int] = set()
    for raw_cik in ciks:
        s_cik = str(raw_cik or "").strip()
        if not s_cik or not s_cik.isdigit():
            continue
        int_cik = int(s_cik)
        if int_cik <= 0 or int_cik in seen_ciks:
            continue
        seen_ciks.add(int_cik)
        urls.append(f"{SEC_ARCHIVES_BASE}/{int_cik}/{adsh_nodash}/{clean_doc}")
    return urls


def _fetch_xml_with_cik_fallback(
    http_client: SecHttpClient,
    ciks: list[Any],
    accession_number: str,
    doc_name: str = "primary_doc.xml",
    *,
    deadline: float | None = None,
) -> tuple[bytes | None, str | None, str | None]:
    """Fetch XML using ciks[0], falling back to ciks[1:] on HTTP 404; returns (xml_bytes, used_url, error)."""
    candidates = build_xml_candidate_urls(ciks, accession_number, doc_name)
    if not candidates:
        return None, None, "missing_cik_or_accession"

    last_err: str | None = None
    for idx, url in enumerate(candidates):
        with _FETCH_CONCURRENCY_SEMAPHORE:
            resp = http_client.get(url, accept="application/xml,text/xml,*/*", deadline=deadline)
        if resp.status == 200 and resp.body:
            return resp.body, url, None
        if resp.status == 404:
            last_err = f"http_404:{url}"
            if idx + 1 < len(candidates):
                continue
            return None, url, last_err
        return None, url, f"http_{resp.status}"
    return None, None, last_err or "xml_fetch_failed"


def _compute_previous_sold_amount(
    http_client: SecHttpClient,
    *,
    ciks: list[Any],
    prev_accession: str,
    deadline: float | None = None,
) -> float | int | None:
    """Fail-soft lookup of previous accession's totalAmountSold for D/A amendment delta calculation."""
    if not prev_accession:
        return None
    try:
        xml_bytes, _used_url, _err = _fetch_xml_with_cik_fallback(
            http_client,
            ciks,
            prev_accession,
            "primary_doc.xml",
            deadline=deadline,
        )
        if not xml_bytes:
            return None
        prev_parsed = parse_form_d_xml(xml_bytes, accession_number=prev_accession)
        return prev_parsed.get("total_amount_sold_usd")
    except (SecHttpError, UnsafeXmlError, ValueError, Exception):
        return None


def _process_single_hit(
    hit: Mapping[str, Any],
    *,
    http_client: SecHttpClient,
    operating_companies_only: bool,
    security_types_filter: set[str],
    min_offering_usd: float | None,
    deadline: float | None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Fetch and parse one EFTS hit. Returns (final_record, filter_reason, error_reason)."""
    hit_id = str(hit.get("_id") or "")
    src = hit.get("_source")
    if not isinstance(src, Mapping):
        return None, None, "missing_source"

    if ":" in hit_id:
        id_adsh, doc_name = hit_id.split(":", 1)
    else:
        id_adsh, doc_name = hit_id, "primary_doc.xml"

    accession = str(src.get("adsh") or id_adsh or "").strip()
    filed_date = str(src.get("file_date") or "").strip() or None
    ciks = list(src.get("ciks") or [])

    try:
        xml_bytes, used_url, fetch_err = _fetch_xml_with_cik_fallback(
            http_client,
            ciks,
            accession,
            doc_name,
            deadline=deadline,
        )
    except SecRateLimitError:
        raise
    except SecHttpError as exc:
        if "deadline exceeded" in str(exc).lower():
            raise
        return None, None, f"xml_fetch_error:{type(exc).__name__}"
    if not xml_bytes or not used_url:
        return None, None, fetch_err or "empty_xml"

    try:
        parsed = parse_form_d_xml(
            xml_bytes,
            accession_number=accession,
            filed_date=filed_date,
            xml_url=used_url,
        )
    except Exception as exc:
        return None, None, f"xml_parse_error:{type(exc).__name__}"

    if operating_companies_only:
        excluded, excl_reason = is_excluded_operating_company(parsed)
        if excluded:
            return None, excl_reason, None

    if security_types_filter:
        rec_sec = set(parsed.get("security_types") or [])
        if not (rec_sec & security_types_filter):
            return None, "security_type_mismatch", None

    if min_offering_usd is not None and min_offering_usd > 0:
        amt = parsed.get("total_offering_amount_usd")
        if amt is None:
            amt = parsed.get("total_amount_sold_usd")
        if amt is None or float(amt) < float(min_offering_usd):
            return None, "below_min_offering_usd", None

    # Compute D/A amendment raise delta against previous accession (fail-soft None on 404)
    if parsed.get("is_amendment") and parsed.get("previous_accession_number"):
        prev_acc = str(parsed["previous_accession_number"])
        all_ciks = list(ciks)
        if parsed.get("cik") and str(parsed["cik"]) not in [str(c) for c in all_ciks]:
            all_ciks.append(parsed["cik"])
        prev_sold = _compute_previous_sold_amount(
            http_client,
            ciks=all_ciks,
            prev_accession=prev_acc,
            deadline=deadline,
        )
        curr_sold = parsed.get("total_amount_sold_usd")
        if prev_sold is not None and curr_sold is not None:
            delta = round(float(curr_sold) - float(prev_sold), 2)
            parsed["amount_sold_delta_usd"] = int(delta) if delta.is_integer() else delta
            parsed["previous_total_amount_sold_usd"] = prev_sold

    # Strip internal parser keys before returning clean record
    clean_record = {k: v for k, v in parsed.items() if not k.startswith("_")}
    clean_record["status"] = "extracted"
    clean_record["charged"] = False
    clean_record["charge_limit_reached"] = False
    return clean_record, None, None


def extract_form_d_filings(
    *,
    days_back: int = 14,
    max_filings: int = 25,
    operating_companies_only: bool = True,
    states: Iterable[str] | str | None = None,
    cik: str | None = None,
    query: str | None = None,
    security_types: Iterable[str] | str | None = None,
    min_offering_usd: float | None = None,
    seen_accessions: set[str] | None = None,
    http_client: SecHttpClient | None = None,
    today_utc: date | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    outer_deadline: float | None = None,
    max_pages: int = MAX_EFTS_PAGES,
) -> ExtractionResult:
    """Search SEC EFTS for Form D / D/A filings, early-filter 3C/SPVs, fetch XML concurrently, and return clean leads."""
    t0 = time.monotonic()
    client = http_client or SecHttpClient()
    end_dt = today_utc or datetime.now(timezone.utc).date()
    safe_days = max(1, min(365, int(days_back)))
    start_dt = end_dt - timedelta(days=safe_days)
    safe_max = max(1, int(max_filings))
    workers = max(1, min(DEFAULT_MAX_WORKERS, int(max_workers)))
    sec_filter = set(_normalize_security_types(security_types))
    seen_set = seen_accessions or set()
    stats = ExtractionStats()

    matched: list[dict[str, Any]] = []
    seen_in_run: set[str] = set()
    offset = 0

    for _page_idx in range(max(1, int(max_pages))):
        if len(matched) >= safe_max:
            break
        if outer_deadline is not None and time.monotonic() >= outer_deadline:
            break

        search_url = build_efts_search_url(
            start_date=start_dt,
            end_date=end_dt,
            offset=offset,
            states=states,
            cik=cik,
            query=query,
        )
        resp = client.get(search_url, accept="application/json", deadline=outer_deadline)
        if resp.status != 200:
            raise SecHttpError(f"SEC EFTS search returned HTTP {resp.status}", status=resp.status)

        doc = json.loads(resp.body.decode("utf-8", errors="replace"))
        hits_obj = doc.get("hits") if isinstance(doc, Mapping) else {}
        total_obj = hits_obj.get("total") if isinstance(hits_obj, Mapping) else {}
        if isinstance(total_obj, Mapping) and isinstance(total_obj.get("value"), int):
            stats.efts_total_hits = int(total_obj["value"])
        page_hits = hits_obj.get("hits") if isinstance(hits_obj, Mapping) else []
        if not isinstance(page_hits, list) or not page_hits:
            break

        stats.efts_pages_fetched += 1
        stats.efts_hits_scanned += len(page_hits)

        candidates: list[Mapping[str, Any]] = []
        for hit in page_hits:
            if not isinstance(hit, Mapping):
                continue
            src = hit.get("_source")
            if not isinstance(src, Mapping):
                continue
            hit_id = str(hit.get("_id") or "")
            adsh = str(src.get("adsh") or (hit_id.split(":", 1)[0] if ":" in hit_id else hit_id)).strip()
            if not adsh or adsh in seen_in_run:
                continue
            seen_in_run.add(adsh)
            if adsh in seen_set:
                stats.skipped_seen_accessions += 1
                continue

            if operating_companies_only:
                early_drop, reason = is_early_spv_or_fund_hit(src)
                if early_drop:
                    stats.early_filtered_3c_spv += 1
                    stats.bump_filter(reason)
                    continue

            candidates.append(hit)

        # Fetch candidate XMLs in bounded chunks so we don't over-fetch beyond safe_max
        idx = 0
        while idx < len(candidates) and len(matched) < safe_max:
            if outer_deadline is not None and time.monotonic() >= outer_deadline:
                break
            needed = safe_max - len(matched)
            chunk_size = max(workers, min(needed * 2, 16))
            chunk = candidates[idx : idx + chunk_size]
            idx += len(chunk)
            stats.xml_fetch_attempted += len(chunk)

            if workers == 1 or len(chunk) == 1:
                outcomes = [
                    _process_single_hit(
                        h,
                        http_client=client,
                        operating_companies_only=operating_companies_only,
                        security_types_filter=sec_filter,
                        min_offering_usd=min_offering_usd,
                        deadline=outer_deadline,
                    )
                    for h in chunk
                ]
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [
                        pool.submit(
                            _process_single_hit,
                            h,
                            http_client=client,
                            operating_companies_only=operating_companies_only,
                            security_types_filter=sec_filter,
                            min_offering_usd=min_offering_usd,
                            deadline=outer_deadline,
                        )
                        for h in chunk
                    ]
                    outcomes = [f.result() for f in futures]

            for rec, filter_reason, err_reason in outcomes:
                if err_reason is not None:
                    stats.xml_fetch_errors += 1
                    stats.bump_filter(err_reason)
                    continue
                if filter_reason is not None:
                    if filter_reason in ("security_type_mismatch", "below_min_offering_usd"):
                        stats.post_xml_filtered_criteria += 1
                    else:
                        stats.post_xml_filtered_spv_re += 1
                    stats.bump_filter(filter_reason)
                    continue
                if rec is not None:
                    stats.xml_fetch_succeeded += 1
                    if rec.get("is_amendment"):
                        stats.amendments_processed += 1
                        if rec.get("amount_sold_delta_usd") is not None:
                            stats.amendments_delta_resolved += 1
                    matched.append(rec)
                    if len(matched) >= safe_max:
                        break

        offset += len(page_hits)
        if stats.efts_total_hits and offset >= stats.efts_total_hits:
            break
        if len(page_hits) < EFTS_PAGE_SIZE:
            break

    stats.returned_count = len(matched)
    stats.elapsed_secs = round(time.monotonic() - t0, 3)
    return ExtractionResult(
        filings=matched,
        stats=stats,
        date_window={"start_date": start_dt.isoformat(), "end_date": end_dt.isoformat()},
    )
