#!/usr/bin/env python3
"""XXE-safe SEC Form D (X0708) XML parser, SPV/3C fund filter, Indefinite/SAFE extractor & founder PII redactor."""

from __future__ import annotations

from collections.abc import Mapping
import math
import re
from typing import Any
import xml.etree.ElementTree as ET

MAX_XML_BYTES = 8 * 1024 * 1024
_FORBIDDEN_XML_DECL_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
_INDEFINITE_RE = re.compile(r"^\s*indefinite\s*$", re.IGNORECASE)
_NULL_AMOUNT_TOKENS = frozenset({"", "n/a", "na", "none", "null", "unknown", "-", "--"})

_SPV_NAME_PATTERNS: tuple[str, ...] = (
    "series ",
    "a series of",
    "co-invest",
    "feeder",
    "master fund",
    ", dst",
)

EXCLUDED_INDUSTRY_GROUP_TYPES: frozenset[str] = frozenset(
    {
        "pooled investment fund",
        "residential",
        "commercial",
        "other real estate",
    }
)

_SAFE_DESC_RE = re.compile(
    r"\b(?:safe|safes)\b|simple\s+agreement\s+for\s+future\s+equity",
    re.IGNORECASE,
)

_COMMERCIAL_OFFICE_RE = re.compile(
    r"\b(?:suite|ste|floor|fl|bldg|building)\b|\b(?:tower|plaza)\b(?!\s+(?:st|street|ave|avenue|blvd|boulevard|rd|road|dr|drive|ln|lane|way|ct|court|pkwy|parkway)\b)",
    re.IGNORECASE,
)
_RESIDENTIAL_UNIT_RE = re.compile(r"\b(?:apt|apartment|ph)\b", re.IGNORECASE)

_CAREOFF_PREFIX_RE = re.compile(r"^\s*c\s*/\s*o[\s:,-]+(?:[^0-9]+?\s+)?(?=\d)", re.IGNORECASE)
_STREET_TOKEN_SUBS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bn\b", re.I), "north"),
    (re.compile(r"\bs\b", re.I), "south"),
    (re.compile(r"\be\b", re.I), "east"),
    (re.compile(r"\bw\b", re.I), "west"),
    (re.compile(r"\bnw\b", re.I), "northwest"),
    (re.compile(r"\bne\b", re.I), "northeast"),
    (re.compile(r"\bsw\b", re.I), "southwest"),
    (re.compile(r"\bse\b", re.I), "southeast"),
    (re.compile(r"\bst\b", re.I), "street"),
    (re.compile(r"\bave\b", re.I), "avenue"),
    (re.compile(r"\bblvd\b", re.I), "boulevard"),
    (re.compile(r"\brd\b", re.I), "road"),
    (re.compile(r"\bdr\b", re.I), "drive"),
    (re.compile(r"\bln\b", re.I), "lane"),
    (re.compile(r"\bct\b", re.I), "court"),
    (re.compile(r"\bpkwy\b", re.I), "parkway"),
    (re.compile(r"\bsq\b", re.I), "square"),
    (re.compile(r"\bpl\b", re.I), "place"),
)

_LEGAL_SUFFIX_RE = re.compile(
    r"""
    (?:\s*,\s*|\s+)
    (?:
        public\s+benefit\s+corporation|
        limited\s+liability\s+company|
        ltd\.?\s+liability\s+co\.?|
        incorporated|
        corporation|
        company|
        limited|
        inc\.?|
        l\.l\.c\.?|
        llc|
        corp\.?|
        ltd\.?|
        l\.l\.p\.?|
        llp|
        l\.p\.?|
        lp|
        p\.b\.c\.?|
        pbc|
        p\.c\.?|
        co\.?|
        plc|
        gmbh|
        s\.a\.?
    )\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)

_YEAR_RE = re.compile(r"^\d{4}$")
_DISPLAY_CIK_TAIL_RE = re.compile(r"\s*\(CIK\s*\d+\)\s*$", re.IGNORECASE)


class UnsafeXmlError(ValueError):
    """Raised when an XML payload contains XXE/DOCTYPE/ENTITY declarations or malformed unsafe bytes."""


def norm_addr(raw: str | None) -> str:
    """Normalize an address string to lowercase alphanumeric characters only for founder PII matching."""
    return re.sub(r"[^a-z0-9]", "", str(raw or "").lower())


def _canonical_street(raw: str | None) -> str:
    """Secondary street canonicalizer handling C/O prefixes and common USPS abbreviations."""
    txt = str(raw or "").strip()
    if not txt:
        return ""
    txt = _CAREOFF_PREFIX_RE.sub("", txt)
    # Remove punctuation except spaces before token expansion
    txt = re.sub(r"[^a-zA-Z0-9\s]", " ", txt)
    for pat, repl in _STREET_TOKEN_SUBS:
        txt = pat.sub(repl, txt)
    return re.sub(r"[^a-z0-9]", "", txt.lower())


def clean_brand_name(entity_name: str | None) -> str:
    """Strip corporate legal suffixes (Inc., LLC, Corp., Ltd., LP, PBC) for B2B domain/ATS lookup."""
    txt = " ".join(str(entity_name or "").split()).strip()
    if not txt:
        return ""
    for _ in range(3):
        updated = _LEGAL_SUFFIX_RE.sub("", txt).strip(" ,.")
        if updated == txt or not updated:
            break
        txt = updated
    return txt.strip(" ,.") or " ".join(str(entity_name or "").split()).strip()


def _parse_sec_amount_or_indefinite(raw_text: str | None) -> tuple[float | int | None, bool]:
    """Parse SEC X0708 dollar amount or 'Indefinite', returning (amount_usd, is_indefinite)."""
    if raw_text is None:
        return None, False
    cleaned = str(raw_text).strip()
    if not cleaned:
        return None, False
    if _INDEFINITE_RE.match(cleaned):
        return None, True
    if cleaned.lower() in _NULL_AMOUNT_TOKENS:
        return None, False

    num_str = cleaned.replace("$", "").replace(",", "").strip()
    try:
        val = float(num_str)
    except ValueError:
        return None, False
    if not math.isfinite(val) or val < 0.0:
        return None, False
    if val.is_integer():
        return int(val), False
    return round(val, 2), False


def parse_sec_xml_safe(xml_payload: bytes | str) -> ET.Element:
    """Pre-filter XML against XXE/DOCTYPE/ENTITY injection before parsing with ElementTree."""
    if isinstance(xml_payload, str):
        raw_bytes = xml_payload.encode("utf-8")
    elif isinstance(xml_payload, (bytes, bytearray)):
        raw_bytes = bytes(xml_payload)
    else:
        raise UnsafeXmlError(f"Expected bytes or str XML payload, got {type(xml_payload).__name__}")

    if not raw_bytes.strip():
        raise UnsafeXmlError("Empty XML payload")
    if len(raw_bytes) > MAX_XML_BYTES:
        raise UnsafeXmlError(f"XML payload exceeds {MAX_XML_BYTES} byte limit")
    if b"\x00" in raw_bytes:
        raise UnsafeXmlError("XML payload contains null byte")
    if _FORBIDDEN_XML_DECL_RE.search(raw_bytes):
        raise UnsafeXmlError("Rejected XML containing forbidden <!DOCTYPE or <!ENTITY declaration (XXE guard)")

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw_bytes = raw_bytes[3:]
    text = raw_bytes.decode("utf-8", errors="replace").lstrip()
    return ET.fromstring(text)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find_child(parent: ET.Element | None, name: str) -> ET.Element | None:
    if parent is None:
        return None
    for child in parent:
        if _strip_ns(child.tag) == name:
            return child
    return None


def _find_children(parent: ET.Element | None, name: str) -> list[ET.Element]:
    if parent is None:
        return []
    return [child for child in parent if _strip_ns(child.tag) == name]


def _child_text(parent: ET.Element | None, *path: str) -> str | None:
    cur = parent
    for part in path:
        cur = _find_child(cur, part)
        if cur is None:
            return None
    txt = (cur.text or "").strip()
    return txt or None


def _parse_bool_flag(raw: str | None) -> bool | None:
    if raw is None:
        return None
    low = raw.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def _parse_int_or_none(raw: str | None) -> int | None:
    if raw is None:
        return None
    cleaned = raw.strip().replace(",", "")
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


def _has_spv_name(name: str | None) -> bool:
    low = " ".join(str(name or "").split()).strip().lower()
    if not low:
        return False
    return any(pat in low for pat in _SPV_NAME_PATTERNS)


def is_early_spv_or_fund_hit(source: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Fast pre-XML filter on EFTS _source JSON: drops 3C* exemptions and SPV/Series/Feeder entity names."""
    items = source.get("items") or []
    if isinstance(items, list):
        for item in items:
            token = str(item or "").strip().upper()
            if token.startswith("3C"):
                return True, f"item_{token.lower()}"

    names = source.get("display_names") or []
    if isinstance(names, list):
        for raw_name in names:
            clean_name = _DISPLAY_CIK_TAIL_RE.sub("", str(raw_name or "")).strip()
            if _has_spv_name(clean_name):
                return True, "spv_entity_name"
    return False, None


def is_excluded_operating_company(parsed: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Post-XML filter for operatingCompaniesOnly=true (drops 3C, Pooled Funds, Real Estate, SPVs; keeps tech/Other)."""
    exemptions = parsed.get("federal_exemptions") or []
    for ex in exemptions:
        if str(ex or "").strip().upper().startswith("3C"):
            return True, f"xml_exemption_{str(ex).strip().lower()}"

    if parsed.get("_is_pooled_investment_fund_type") is True:
        return True, "xml_pooled_investment_fund_security"

    ind = str(parsed.get("industry_group") or "").strip().lower()
    if ind in EXCLUDED_INDUSTRY_GROUP_TYPES:
        return True, f"excluded_industry:{parsed.get('industry_group')}"

    if _has_spv_name(parsed.get("entity_name")):
        return True, "xml_spv_entity_name"

    return False, None


def _is_commercial_office_address(street1: str | None, street2: str | None) -> bool:
    combined = " ".join(part for part in (street1, street2) if part).strip()
    if not combined:
        return False
    if _RESIDENTIAL_UNIT_RE.search(combined):
        return False
    return bool(_COMMERCIAL_OFFICE_RE.search(combined))


def _format_related_person_name(rp_el: ET.Element) -> str:
    name_el = _find_child(rp_el, "relatedPersonName")
    first = _child_text(name_el, "firstName")
    middle = _child_text(name_el, "middleName")
    last = _child_text(name_el, "lastName")
    parts: list[str] = []
    if first and not (first.upper() in ("N/A", "NA", "NONE") and last):
        parts.append(first)
    if middle and middle.upper() not in ("N/A", "NA", "NONE"):
        parts.append(middle)
    if last:
        parts.append(last)
    return " ".join(parts).strip()


def parse_form_d_xml(
    xml_payload: bytes | str,
    *,
    accession_number: str = "",
    filed_date: str | None = None,
    xml_url: str = "",
) -> dict[str, Any]:
    """Parse an SEC EDGAR Form D / D/A X0708 XML document with strict PII redaction and SAFE/Indefinite signals."""
    root = parse_sec_xml_safe(xml_payload)
    if _strip_ns(root.tag) != "edgarSubmission":
        raise UnsafeXmlError(f"Unexpected root XML tag {_strip_ns(root.tag)!r}; expected 'edgarSubmission'")

    schema_version = _child_text(root, "schemaVersion")
    submission_type = _child_text(root, "submissionType") or "D"

    primary = _find_child(root, "primaryIssuer")
    issuer_cik_raw = _child_text(primary, "cik") or ""
    issuer_cik = issuer_cik_raw.zfill(10) if issuer_cik_raw.isdigit() else (issuer_cik_raw or None)
    entity_name = _child_text(primary, "entityName") or ""
    brand_name = clean_brand_name(entity_name)

    issuer_addr = _find_child(primary, "issuerAddress")
    issuer_street1 = _child_text(issuer_addr, "street1")
    issuer_street2 = _child_text(issuer_addr, "street2")
    issuer_city = _child_text(issuer_addr, "city")
    issuer_state = _child_text(issuer_addr, "stateOrCountry")
    issuer_zip = _child_text(issuer_addr, "zipCode")
    issuer_phone_raw = _child_text(primary, "issuerPhoneNumber")
    jurisdiction_of_inc = _child_text(primary, "jurisdictionOfInc")
    entity_type = _child_text(primary, "entityType")

    yoi_el = _find_child(primary, "yearOfInc")
    yoi_val_raw = _child_text(yoi_el, "value")
    year_of_inc = int(yoi_val_raw) if (yoi_val_raw and _YEAR_RE.match(yoi_val_raw)) else None
    year_of_inc_status: str | None = None
    if _parse_bool_flag(_child_text(yoi_el, "withinFiveYears")) is True:
        year_of_inc_status = "within_five_years"
    elif _parse_bool_flag(_child_text(yoi_el, "overFiveYears")) is True:
        year_of_inc_status = "over_five_years"
    elif _parse_bool_flag(_child_text(yoi_el, "yetToBeFormed")) is True:
        year_of_inc_status = "yet_to_be_formed"

    # Extract relatedPersonsList while collecting internal-only street1 keys for residential HQ check.
    # NEVER emit street1, street2, or zipCode of related persons in any returned dictionary.
    rp_list_el = _find_child(root, "relatedPersonsList")
    related_persons: list[dict[str, Any]] = []
    rp_norm_streets: set[str] = set()
    rp_canon_streets: set[str] = set()
    for rp_el in _find_children(rp_list_el, "relatedPersonInfo"):
        rp_addr_el = _find_child(rp_el, "relatedPersonAddress")
        rp_s1 = _child_text(rp_addr_el, "street1")
        rp_s2 = _child_text(rp_addr_el, "street2")
        for cand_rp in (rp_s1, f"{rp_s1} {rp_s2}".strip() if (rp_s1 and rp_s2) else None):
            if cand_rp:
                n_rp = norm_addr(cand_rp)
                if n_rp:
                    rp_norm_streets.add(n_rp)
                c_rp = _canonical_street(cand_rp)
                if c_rp:
                    rp_canon_streets.add(c_rp)

        rel_list_el = _find_child(rp_el, "relatedPersonRelationshipList")
        relationships = [
            (r.text or "").strip()
            for r in _find_children(rel_list_el, "relationship")
            if (r.text or "").strip()
        ]
        related_persons.append(
            {
                "full_name": _format_related_person_name(rp_el),
                "relationships": relationships,
                "title": _child_text(rp_el, "relationshipClarification"),
                "city": _child_text(rp_addr_el, "city"),
                "state_or_country": _child_text(rp_addr_el, "stateOrCountry"),
            }
        )

    # Founder residential HQ redaction check (handles split street1/street2 across issuer vs relatedPerson)
    issuer_candidates: list[str] = []
    if issuer_street1:
        issuer_candidates.append(issuer_street1)
        if issuer_street2:
            issuer_candidates.append(f"{issuer_street1} {issuer_street2}")
        if re.match(r"^\s*c\s*/\s*o\b", issuer_street1, re.IGNORECASE) and issuer_street2:
            issuer_candidates.append(issuer_street2)
    matches_related_person = any(
        (norm_addr(cand) in rp_norm_streets) or (_canonical_street(cand) in rp_canon_streets)
        for cand in issuer_candidates
        if norm_addr(cand) or _canonical_street(cand)
    )
    is_commercial = _is_commercial_office_address(issuer_street1, issuer_street2)
    residential_hq_redacted = bool(matches_related_person and not is_commercial)

    if residential_hq_redacted:
        issuer_street: str | None = None
        issuer_zip_out: str | None = None
        issuer_phone: str | None = None
    else:
        street_parts = [p for p in (issuer_street1, issuer_street2) if p]
        issuer_street = ", ".join(street_parts) if street_parts else None
        issuer_zip_out = issuer_zip
        issuer_phone = issuer_phone_raw

    # OfferingData extraction
    offering = _find_child(root, "offeringData")
    industry_el = _find_child(offering, "industryGroup")
    industry_group = _child_text(industry_el, "industryGroupType")
    investment_fund_type = _child_text(industry_el, "investmentFundInfo", "investmentFundType")
    revenue_range = _child_text(offering, "issuerSize", "revenueRange")

    fed_el = _find_child(offering, "federalExemptionsExclusions")
    federal_exemptions = [
        (item.text or "").strip()
        for item in _find_children(fed_el, "item")
        if (item.text or "").strip()
    ]

    tof_el = _find_child(offering, "typeOfFiling")
    noa_el = _find_child(tof_el, "newOrAmendment")
    is_amendment_flag = _parse_bool_flag(_child_text(noa_el, "isAmendment"))
    is_amendment = bool(submission_type.upper() == "D/A" or is_amendment_flag is True)
    previous_accession_number = _child_text(noa_el, "previousAccessionNumber")

    dofs_el = _find_child(tof_el, "dateOfFirstSale")
    date_of_first_sale = _child_text(dofs_el, "value")
    yet_to_occur_flag = _parse_bool_flag(_child_text(dofs_el, "yetToOccur"))
    first_sale_yet_to_occur: bool | None
    if yet_to_occur_flag is True:
        first_sale_yet_to_occur = True
    elif date_of_first_sale:
        first_sale_yet_to_occur = False
    else:
        first_sale_yet_to_occur = None

    more_than_one_year = _parse_bool_flag(_child_text(offering, "durationOfOffering", "moreThanOneYear"))

    # Securities & SAFE round detection
    sec_el = _find_child(offering, "typesOfSecuritiesOffered")
    is_equity = _parse_bool_flag(_child_text(sec_el, "isEquityType")) is True
    is_debt = _parse_bool_flag(_child_text(sec_el, "isDebtType")) is True
    is_option_warrant = _parse_bool_flag(_child_text(sec_el, "isOptionToAcquireType")) is True
    is_security_to_acquire = _parse_bool_flag(_child_text(sec_el, "isSecurityToBeAcquiredType")) is True
    is_pooled_fund_sec = _parse_bool_flag(_child_text(sec_el, "isPooledInvestmentFundType")) is True
    is_other_sec = _parse_bool_flag(_child_text(sec_el, "isOtherType")) is True
    other_sec_desc = _child_text(sec_el, "descriptionOfOtherType")

    is_safe_round = bool(
        is_security_to_acquire
        or (other_sec_desc and _SAFE_DESC_RE.search(other_sec_desc))
    )

    security_types: list[str] = []
    if is_equity:
        security_types.append("equity")
    if is_debt:
        security_types.append("debt")
    if is_option_warrant:
        security_types.append("option_warrant")
    if is_safe_round:
        security_types.append("safe")
    if is_pooled_fund_sec:
        security_types.append("pooled_investment_fund")
    if is_other_sec and "other" not in security_types:
        security_types.append("other")

    # All 6 monetary amounts via _parse_sec_amount_or_indefinite
    sales_amounts = _find_child(offering, "offeringSalesAmounts")
    total_offering_usd, total_offering_indef = _parse_sec_amount_or_indefinite(
        _child_text(sales_amounts, "totalOfferingAmount")
    )
    total_sold_usd, total_sold_indef = _parse_sec_amount_or_indefinite(
        _child_text(sales_amounts, "totalAmountSold")
    )
    total_remaining_usd, total_rem_indef = _parse_sec_amount_or_indefinite(
        _child_text(sales_amounts, "totalRemaining")
    )
    sales_comm_usd, sales_comm_indef = _parse_sec_amount_or_indefinite(
        _child_text(offering, "salesCommissionsFindersFees", "salesCommissions", "dollarAmount")
    )
    finders_fees_usd, finders_fees_indef = _parse_sec_amount_or_indefinite(
        _child_text(offering, "salesCommissionsFindersFees", "findersFees", "dollarAmount")
    )
    min_invest_usd, min_invest_indef = _parse_sec_amount_or_indefinite(
        _child_text(offering, "minimumInvestmentAccepted")
    )

    is_indefinite_offering = bool(
        total_offering_indef or total_rem_indef or total_sold_indef or sales_comm_indef or finders_fees_indef or min_invest_indef
    )
    if (
        not is_indefinite_offering
        and total_offering_usd is not None
        and total_offering_usd > 0
        and total_sold_usd is not None
    ):
        round_progress_pct: float | None = round((float(total_sold_usd) / float(total_offering_usd)) * 100.0, 2)
    else:
        round_progress_pct = None

    investors_el = _find_child(offering, "investors")
    has_non_accredited = _parse_bool_flag(_child_text(investors_el, "hasNonAccreditedInvestors"))
    total_investors_count = _parse_int_or_none(_child_text(investors_el, "totalNumberAlreadyInvested"))

    record: dict[str, Any] = {
        "accession_number": accession_number or None,
        "submission_type": submission_type,
        "schema_version": schema_version,
        "filed_date": filed_date,
        "xml_url": xml_url or None,
        "cik": issuer_cik,
        "entity_name": entity_name,
        "clean_brand_name": brand_name,
        "entity_type": entity_type,
        "jurisdiction_of_inc": jurisdiction_of_inc,
        "year_of_inc": year_of_inc,
        "year_of_inc_status": year_of_inc_status,
        "industry_group": industry_group,
        "investment_fund_type": investment_fund_type,
        "revenue_range": revenue_range,
        "federal_exemptions": federal_exemptions,
        "issuer_city": issuer_city,
        "issuer_state": issuer_state,
        "issuer_zip": issuer_zip_out,
        "issuer_street": issuer_street,
        "issuer_phone": issuer_phone,
        "residential_hq_redacted": residential_hq_redacted,
        "is_amendment": is_amendment,
        "previous_accession_number": previous_accession_number,
        "date_of_first_sale": date_of_first_sale,
        "first_sale_yet_to_occur": first_sale_yet_to_occur,
        "more_than_one_year": more_than_one_year,
        "security_types": security_types,
        "is_safe_round": is_safe_round,
        "other_security_description": other_sec_desc,
        "total_offering_amount_usd": total_offering_usd,
        "total_amount_sold_usd": total_sold_usd,
        "total_remaining_usd": total_remaining_usd,
        "is_indefinite_offering": is_indefinite_offering,
        "round_progress_pct": round_progress_pct,
        "amount_sold_delta_usd": None,
        "minimum_investment_usd": min_invest_usd,
        "sales_commissions_usd": sales_comm_usd,
        "finders_fees_usd": finders_fees_usd,
        "has_non_accredited_investors": has_non_accredited,
        "total_investors_count": total_investors_count,
        "related_persons": related_persons,
        "b2b_pipeline_next_steps": {
            "step_1_domain_enrichment": {
                "actor": "aurelia-labs/b2b-domain-lead-enricher-mcp",
                "tool": "enrich_b2b_domains",
                "lookup_query": brand_name or entity_name,
                "hint": "Resolve company domain from clean_brand_name, then enrich verified role emails, MX/SPF/DMARC, and 150+ tech stack signals.",
            },
            "step_2_hiring_signals": {
                "actor": "aurelia-labs/ats-hiring-signals-mcp",
                "hint": "Track post-funding hiring surges via Greenhouse/Lever/Ashby/Workday boards detected in step 1.",
            },
        },
        "_is_pooled_investment_fund_type": is_pooled_fund_sec,
    }
    return record
