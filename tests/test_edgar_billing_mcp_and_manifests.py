#!/usr/bin/env python3
"""Offline tests for EFTS push-down, CIK fallback, D/A delta, Named KVS batch, StandbyBilling v2, MCP & manifests."""

from __future__ import annotations

import asyncio
from datetime import date
from decimal import Decimal
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import urllib.request
import zipfile

from src.edgar_client import (
    build_efts_search_url,
    build_xml_candidate_urls,
    extract_form_d_filings,
)
from src.main import _extract_pricing_state, build_standby_http_server, run_apify_actor
from src.mcp_server import MCP_TOOLS, handle_mcp_request, process_line
from src.sec_http import SecHttpClient, TokenBucketRateLimiter
from src.standby_billing import BillingError, StandbyBilling, settle_filing_results


def _make_xml(
    *,
    sub_type: str = "D",
    cik: str = "0002168001",
    entity: str = "VectorOps, Inc.",
    industry: str = "Other Technology",
    tot_off: str = "2000000",
    tot_sold: str = "1000000",
    tot_rem: str = "1000000",
    prev_acc: str | None = None,
    sec_tag: str = "<isEquityType>true</isEquityType>",
) -> bytes:
    amend_xml = (
        f"<isAmendment>true</isAmendment><previousAccessionNumber>{prev_acc}</previousAccessionNumber>"
        if sub_type == "D/A" and prev_acc
        else "<isAmendment>false</isAmendment>"
    )
    return (
        f"""<?xml version="1.0"?>
<edgarSubmission>
  <schemaVersion>X0708</schemaVersion>
  <submissionType>{sub_type}</submissionType>
  <primaryIssuer>
    <cik>{cik}</cik>
    <entityName>{entity}</entityName>
    <issuerAddress><street1>100 Market St</street1><street2>Suite 500</street2><city>San Francisco</city><stateOrCountry>CA</stateOrCountry><zipCode>94105</zipCode></issuerAddress>
    <issuerPhoneNumber>415-555-0101</issuerPhoneNumber>
    <entityType>Corporation</entityType>
    <yearOfInc><withinFiveYears>true</withinFiveYears><value>2025</value></yearOfInc>
  </primaryIssuer>
  <relatedPersonsList>
    <relatedPersonInfo>
      <relatedPersonName><firstName>Alex</firstName><lastName>Chen</lastName></relatedPersonName>
      <relatedPersonAddress><street1>100 Market St</street1><street2>Suite 500</street2><city>San Francisco</city><stateOrCountry>CA</stateOrCountry><zipCode>94105</zipCode></relatedPersonAddress>
      <relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>
      <relationshipClarification>CEO</relationshipClarification>
    </relatedPersonInfo>
  </relatedPersonsList>
  <offeringData>
    <industryGroup><industryGroupType>{industry}</industryGroupType></industryGroup>
    <issuerSize><revenueRange>Decline to Disclose</revenueRange></issuerSize>
    <federalExemptionsExclusions><item>06b</item></federalExemptionsExclusions>
    <typeOfFiling><newOrAmendment>{amend_xml}</newOrAmendment><dateOfFirstSale><value>2026-12-01</value></dateOfFirstSale></typeOfFiling>
    <typesOfSecuritiesOffered>{sec_tag}</typesOfSecuritiesOffered>
    <minimumInvestmentAccepted>25000</minimumInvestmentAccepted>
    <offeringSalesAmounts>
      <totalOfferingAmount>{tot_off}</totalOfferingAmount>
      <totalAmountSold>{tot_sold}</totalAmountSold>
      <totalRemaining>{tot_rem}</totalRemaining>
    </offeringSalesAmounts>
    <investors><hasNonAccreditedInvestors>false</hasNonAccreditedInvestors><totalNumberAlreadyInvested>5</totalNumberAlreadyInvested></investors>
    <salesCommissionsFindersFees><salesCommissions><dollarAmount>0</dollarAmount></salesCommissions><findersFees><dollarAmount>0</dollarAmount></findersFees></salesCommissionsFindersFees>
  </offeringData>
</edgarSubmission>""".encode("utf-8")
    )


class _FakeChargingManager:
    def __init__(self, *, is_multi_tenant: bool = True, max_total: Decimal | None = None, per_event_price: Decimal = Decimal("0.0025")) -> None:
        self.is_multi_tenant = is_multi_tenant
        self._max_total = max_total
        self._price = per_event_price

    def get_pricing_info(self):
        return {
            "is_pay_per_event": True,
            "per_event_prices": {"filing_extracted": self._price},
            "max_total_charge_usd": self._max_total,
        }


class _FakeNamedKvs:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get_value(self, key: str):
        return self.data.get(key)

    async def set_value(self, key: str, value, content_type: str = ""):
        self.data[key] = value


class _FakeActor:
    def __init__(self, *, multi_tenant: bool = True, charge_cap: int | None = None, raise_on_charge: bool = False, batch_input: dict | None = None) -> None:
        self.cm = _FakeChargingManager(is_multi_tenant=multi_tenant)
        self.charge_cap = charge_cap
        self.raise_on_charge = raise_on_charge
        self.batch_input = batch_input or {"daysBack": 14, "maxFilings": 5, "operatingCompaniesOnly": True}
        self.charges: list[tuple[str, int, str | None]] = []
        self.pushed_items: list[dict] = []
        self.kv_store: dict[str, str] = {}
        self.named_kvs: dict[str, _FakeNamedKvs] = {}

    def get_charging_manager(self):
        return self.cm

    async def get_input(self):
        return self.batch_input

    async def set_value(self, key: str, value: str, content_type: str = ""):
        self.kv_store[key] = value

    async def open_key_value_store(self, name: str | None = None):
        kname = name or "__default__"
        if kname not in self.named_kvs:
            self.named_kvs[kname] = _FakeNamedKvs()
        return self.named_kvs[kname]

    async def push_data(self, items):
        if isinstance(items, list):
            self.pushed_items.extend(items)
        else:
            self.pushed_items.append(items)

    async def charge(self, event_name: str, count: int = 1, request_id: str | None = None, idempotency_key: str | None = None):
        self.charges.append((event_name, count, request_id))
        if self.raise_on_charge:
            raise RuntimeError("Apify charge failure")
        if self.charge_cap is not None and count > self.charge_cap:
            return {"charged_count": self.charge_cap, "event_charge_limit_reached": True}
        return {"charged_count": count, "event_charge_limit_reached": False}


def _route_transport(routes: dict[str, tuple[int, bytes]]):
    def _transport(url: str, headers: dict[str, str], timeout: float):
        if url in routes:
            status, body = routes[url]
        else:
            status, body = 404, b""
        return status, {"content-type": "application/json"}, io.BytesIO(body).read, lambda: None

    return _transport


class EdgarBillingMcpAndManifestsTests(unittest.TestCase):
    def test_efts_pushdown_url_params_and_candidate_xml_urls(self) -> None:
        url = build_efts_search_url(
            start_date=date(2026, 12, 1),
            end_date=date(2026, 12, 14),
            offset=100,
            states=["ca", "NY"],
            cik="2168396",
            query='"Robotics"',
        )
        self.assertIn("forms=D", url)
        self.assertIn("dateRange=custom", url)
        self.assertIn("from=100", url)
        self.assertIn("locationCodes=CA%2CNY", url)
        self.assertIn("ciks=0002168396", url)
        self.assertIn("q=%22Robotics%22", url)

        cands = build_xml_candidate_urls(["000111", "000222", "000111"], "000111-26-000001", "primary_doc.xml")
        self.assertEqual(
            cands,
            [
                "https://www.sec.gov/Archives/edgar/data/111/00011126000001/primary_doc.xml",
                "https://www.sec.gov/Archives/edgar/data/222/00011126000001/primary_doc.xml",
            ],
        )

    def test_cik_fallback_on_404_and_da_delta_resolution(self) -> None:
        efts_url = build_efts_search_url(start_date=date(2026, 11, 30), end_date=date(2026, 12, 14), offset=0)
        efts_doc = {
            "hits": {
                "total": {"value": 2},
                "hits": [
                    {
                        "_id": "0009990001-26-000001:primary_doc.xml",
                        "_source": {"adsh": "0009990001-26-000001", "ciks": ["0009990001"], "items": ["06B", "3C.1"], "display_names": ["Alpha Fund LP"], "file_date": "2026-12-14"},
                    },
                    {
                        "_id": "0002168001-26-000002:primary_doc.xml",
                        "_source": {"adsh": "0002168001-26-000002", "ciks": ["0000000111", "0002168001"], "items": ["06B"], "display_names": ["VectorOps, Inc."], "file_date": "2026-12-14"},
                    },
                ],
            }
        }
        routes = {
            efts_url: (200, json.dumps(efts_doc).encode("utf-8")),
            "https://www.sec.gov/Archives/edgar/data/111/000216800126000002/primary_doc.xml": (404, b""),
            "https://www.sec.gov/Archives/edgar/data/2168001/000216800126000002/primary_doc.xml": (
                200,
                _make_xml(sub_type="D/A", cik="0002168001", entity="VectorOps, Inc.", tot_off="5000000", tot_sold="3250000", tot_rem="1750000", prev_acc="0002168001-26-000001"),
            ),
            "https://www.sec.gov/Archives/edgar/data/2168001/000216800126000001/primary_doc.xml": (
                200,
                _make_xml(sub_type="D", cik="0002168001", entity="VectorOps, Inc.", tot_off="5000000", tot_sold="1250000", tot_rem="3750000"),
            ),
        }
        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_route_transport(routes))
        res = extract_form_d_filings(days_back=14, max_filings=10, http_client=client, today_utc=date(2026, 12, 14), max_workers=2)
        self.assertEqual(res.stats.early_filtered_3c_spv, 1)
        self.assertEqual(len(res.filings), 1)
        self.assertEqual(res.filings[0]["amount_sold_delta_usd"], 2000000)
        self.assertEqual(res.filings[0]["previous_total_amount_sold_usd"], 1250000)

    def test_da_previous_accession_404_fails_soft_to_none(self) -> None:
        efts_url = build_efts_search_url(start_date=date(2026, 11, 30), end_date=date(2026, 12, 14), offset=0)
        efts_doc = {
            "hits": {
                "total": {"value": 1},
                "hits": [{"_id": "0002168002-26-000002:primary_doc.xml", "_source": {"adsh": "0002168002-26-000002", "ciks": ["0002168002"], "items": ["06B"], "display_names": ["MissingPrev, Inc."], "file_date": "2026-12-13"}}],
            }
        }
        routes = {
            efts_url: (200, json.dumps(efts_doc).encode("utf-8")),
            "https://www.sec.gov/Archives/edgar/data/2168002/000216800226000002/primary_doc.xml": (
                200,
                _make_xml(sub_type="D/A", cik="0002168002", entity="MissingPrev, Inc.", prev_acc="0002168002-25-000001"),
            ),
        }
        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_route_transport(routes))
        res = extract_form_d_filings(days_back=14, max_filings=10, http_client=client, today_utc=date(2026, 12, 14), max_workers=1)
        self.assertEqual(len(res.filings), 1)
        self.assertTrue(res.filings[0]["is_amendment"])
        self.assertIsNone(res.filings[0]["amount_sold_delta_usd"])

    def test_efts_pagination_and_security_type_min_offering_filters(self) -> None:
        url_p0 = build_efts_search_url(start_date=date(2026, 11, 30), end_date=date(2026, 12, 14), offset=0)
        url_p1 = build_efts_search_url(start_date=date(2026, 11, 30), end_date=date(2026, 12, 14), offset=100)
        p0_hits = [
            {"_id": f"000200000{i}-26-000001:primary_doc.xml", "_source": {"adsh": f"000200000{i}-26-000001", "ciks": [f"000200000{i}"], "items": ["06B", "3C"], "display_names": [f"Fund {i}"], "file_date": "2026-12-14"}}
            for i in range(100)
        ]
        p1_hits = [
            {"_id": "0002169001-26-000001:primary_doc.xml", "_source": {"adsh": "0002169001-26-000001", "ciks": ["0002169001"], "items": ["06B"], "display_names": ["SafeCo, Inc."], "file_date": "2026-12-14"}},
            {"_id": "0002169002-26-000001:primary_doc.xml", "_source": {"adsh": "0002169002-26-000001", "ciks": ["0002169002"], "items": ["06B"], "display_names": ["EquityCo, Inc."], "file_date": "2026-12-14"}},
        ]
        routes = {
            url_p0: (200, json.dumps({"hits": {"total": {"value": 102}, "hits": p0_hits}}).encode("utf-8")),
            url_p1: (200, json.dumps({"hits": {"total": {"value": 102}, "hits": p1_hits}}).encode("utf-8")),
            "https://www.sec.gov/Archives/edgar/data/2169001/000216900126000001/primary_doc.xml": (
                200,
                _make_xml(cik="0002169001", entity="SafeCo, Inc.", tot_off="1500000", sec_tag="<isOtherType>true</isOtherType><descriptionOfOtherType>SAFE</descriptionOfOtherType>"),
            ),
            "https://www.sec.gov/Archives/edgar/data/2169002/000216900226000001/primary_doc.xml": (
                200,
                _make_xml(cik="0002169002", entity="EquityCo, Inc.", tot_off="100000", sec_tag="<isEquityType>true</isEquityType>"),
            ),
        }
        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_route_transport(routes))
        res = extract_form_d_filings(
            days_back=14,
            max_filings=5,
            security_types=["safe"],
            min_offering_usd=500000,
            http_client=client,
            today_utc=date(2026, 12, 14),
            max_workers=2,
        )
        self.assertEqual(res.stats.efts_pages_fetched, 2)
        self.assertEqual(res.stats.early_filtered_3c_spv, 100)
        self.assertEqual(len(res.filings), 1)
        self.assertEqual(res.filings[0]["clean_brand_name"], "SafeCo")

    def test_settle_zero_matches_incurs_zero_charges(self) -> None:
        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            actor = _FakeActor(multi_tenant=True)
            billing = StandbyBilling(actor, loop, required=True, configured_events={"filing_extracted"}, event_prices={"filing_extracted": Decimal("0.0025")}, max_total_charge_usd=None)
            settled, limited = settle_filing_results([], billing.session("req-zero"))
            self.assertEqual(settled, [])
            self.assertFalse(limited)
            self.assertEqual(actor.charges, [])
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_charge_before_deliver_redacts_beyond_cap_and_forbids_apify_start(self) -> None:
        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            actor = _FakeActor(multi_tenant=True, charge_cap=1)
            billing = StandbyBilling(actor, loop, required=True, configured_events={"filing_extracted"}, event_prices={"filing_extracted": Decimal("0.0025")}, max_total_charge_usd=None)
            sample = [
                {"accession_number": "A1", "status": "extracted", "entity_name": "One Inc.", "clean_brand_name": "One", "total_offering_amount_usd": 1000, "related_persons": [{"full_name": "A"}], "xml_url": "https://www.sec.gov/1"},
                {"accession_number": "A2", "status": "extracted", "entity_name": "Two Inc.", "clean_brand_name": "Two", "total_offering_amount_usd": 2000, "related_persons": [{"full_name": "B"}], "xml_url": "https://www.sec.gov/2"},
            ]
            settled, limited = settle_filing_results(sample, billing.session("req-cap"))
            self.assertTrue(limited)
            self.assertEqual(actor.charges, [("filing_extracted", 2, "req-cap")])
            self.assertTrue(settled[0]["charged"])
            self.assertEqual(settled[1]["status"], "charge_limit_reached")
            self.assertFalse(settled[1]["charged"])
            self.assertEqual(settled[1]["related_persons"], [])
            with self.assertRaises(BillingError):
                billing.charge("apify-actor-start", 1, "req-cap")
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_standby_billing_v2_tier_priced_events_and_single_tenant_gate(self) -> None:
        class _TieredCm:
            def __init__(self, mt: bool) -> None:
                self.is_multi_tenant = mt
                self._tier_priced_events = {"filing_extracted"}

            def get_pricing_info(self):
                return {"is_pay_per_event": True, "per_event_prices": {}, "max_total_charge_usd": None}

        class _TieredActor(_FakeActor):
            def __init__(self, mt: bool) -> None:
                super().__init__(multi_tenant=mt)
                self.cm = _TieredCm(mt)

        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            mt = _TieredActor(True)
            b_mt = StandbyBilling(mt, loop, required=True, configured_events=set(), event_prices={}, max_total_charge_usd=None)
            self.assertTrue(b_mt.is_ready())
            self.assertTrue(b_mt.is_event_billable("filing_extracted"))

            st = _TieredActor(False)
            b_st = StandbyBilling(st, loop, required=True, configured_events=set(), event_prices={}, max_total_charge_usd=None, tier_priced_events={"filing_extracted"})
            self.assertFalse(b_st.is_ready())
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_extract_pricing_state_reads_tiered_events_and_nan_max_total(self) -> None:
        class _RawTieredActor:
            def get_charging_manager(self):
                class _Cm:
                    is_multi_tenant = True

                    def get_pricing_info(self):
                        return {
                            "pricingModel": "PAY_PER_EVENT",
                            "pricingPerEvent": {
                                "actorChargeEvents": {
                                    "apify-actor-start": {"eventPriceUsd": 0.00005},
                                    "filing_extracted": {"eventTieredPricingUsd": {"FREE": {"tieredEventPriceUsd": 0.0025}}},
                                }
                            },
                        }

                return _Cm()

        is_ppe, cfg, prices, _max_u, tier = _extract_pricing_state(_RawTieredActor())
        self.assertTrue(is_ppe)
        self.assertEqual(prices, {"apify-actor-start": Decimal("0.00005")})
        self.assertEqual(tier, {"filing_extracted"})
        self.assertEqual(cfg, {"apify-actor-start", "filing_extracted"})

        with patch.dict(os.environ, {"ACTOR_MAX_TOTAL_CHARGE_USD": "NaN"}):
            _, _, _, max_usd, _ = _extract_pricing_state(_FakeActor(multi_tenant=True))
        self.assertIsNone(max_usd)

    def test_standby_billing_magicmock_and_bare_string_guards(self) -> None:
        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            mm_actor = MagicMock()
            mm_actor.get_charging_manager().is_multi_tenant = True
            mm_actor.charge = AsyncMock(return_value=MagicMock())
            b = StandbyBilling(
                mm_actor,
                loop,
                required=True,
                configured_events={"filing_extracted"},
                event_prices={},
                max_total_charge_usd=None,
                tier_priced_events="filing_extracted",
            )
            self.assertEqual(b._tier_priced, set())
            with self.assertRaises(BillingError):
                b.charge("filing_extracted", 1, "req-mm")
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_standby_http_server_health_and_mcp_billing_contract(self) -> None:
        class _TieredCm:
            is_multi_tenant = True
            _tier_priced_events = {"filing_extracted"}

            def get_pricing_info(self):
                return {"is_pay_per_event": True, "per_event_prices": {}, "max_total_charge_usd": None}

        class _TieredActor(_FakeActor):
            def __init__(self) -> None:
                super().__init__(multi_tenant=True)
                self.cm = _TieredCm()

        def _hit_transport(url: str, headers: dict[str, str], timeout: float):
            if "search-index" in url and "q=EMPTY" in url:
                return 200, {}, io.BytesIO(json.dumps({"hits": {"total": {"value": 0}, "hits": []}}).encode("utf-8")).read, lambda: None
            if "search-index" in url:
                doc = {"hits": {"total": {"value": 1}, "hits": [{"_id": "0002168001-26-000001:primary_doc.xml", "_source": {"adsh": "0002168001-26-000001", "ciks": ["0002168001"], "items": ["06B"], "display_names": ["VectorOps, Inc."], "file_date": "2026-12-14"}}]}}
                return 200, {}, io.BytesIO(json.dumps(doc).encode("utf-8")).read, lambda: None
            return 200, {}, io.BytesIO(_make_xml()).read, lambda: None

        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            actor = _TieredActor()
            with patch("src.main._fetch_run_tenancy", side_effect=AssertionError("must not call _fetch_run_tenancy at t=0")):
                http_client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_hit_transport)
                srv = build_standby_http_server(actor, host="127.0.0.1", port=0, client=http_client, loop=loop)
                port = srv.server_address[1]
                st = threading.Thread(target=srv.serve_forever, daemon=True)
                st.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as hresp:
                        hdata = json.loads(hresp.read().decode("utf-8"))
                    self.assertTrue(hdata["billing_ready"])
                    self.assertEqual(hdata["tenancy"], "MULTI_TENANT")

                    req_missing = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "extract_sec_form_d_filings", "arguments": {"daysBack": 14, "maxFilings": 5}}}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_missing, timeout=5) as mresp:
                        mdata = json.loads(mresp.read().decode("utf-8"))
                    self.assertTrue(mdata["result"]["isError"])
                    self.assertEqual(actor.charges, [])

                    req_ok = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "extract_sec_form_d_filings", "arguments": {"daysBack": 14, "maxFilings": 5}}}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-Actor-Request-ID": "req-ok-1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_ok, timeout=5) as oresp:
                        odata = json.loads(oresp.read().decode("utf-8"))
                    inner_ok = json.loads(odata["result"]["content"][0]["text"])
                    self.assertEqual(inner_ok["items_count"], 1)
                    self.assertTrue(inner_ok["filings"][0]["charged"])
                    self.assertEqual(actor.charges, [("filing_extracted", 1, "req-ok-1")])
                finally:
                    srv.shutdown()
                    srv.server_close()
                    st.join(timeout=2.0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_mcp_tool_schema_and_standby_argument_guards(self) -> None:
        self.assertEqual(len(MCP_TOOLS), 1)
        self.assertEqual(MCP_TOOLS[0]["name"], "extract_sec_form_d_filings")
        too_many = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "extract_sec_form_d_filings", "arguments": {"maxFilings": 26}}})
        self.assertEqual(too_many["error"]["code"], -32602)
        no_kvs = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "extract_sec_form_d_filings", "arguments": {"onlyNewFilings": True}}})
        self.assertEqual(no_kvs["error"]["code"], -32602)

    def test_stdio_process_line_and_direct_mcp_entrypoint(self) -> None:
        init_out = json.loads(process_line('{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}'))
        self.assertEqual(init_out["result"]["serverInfo"]["name"], "sec-form-d-funding-signals-mcp")
        self.assertEqual(init_out["result"]["serverInfo"]["version"], "1.0.0")

        proj_root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, str(proj_root / "src" / "mcp_server.py")],
            input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n',
            cwd=str(proj_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        resp = json.loads(proc.stdout.strip())
        self.assertEqual(resp["result"]["serverInfo"]["name"], "sec-form-d-funding-signals-mcp")

    def test_batch_only_new_filings_named_kvs_deduplication(self) -> None:
        def _batch_transport(url: str, headers: dict[str, str], timeout: float):
            if "search-index" in url:
                doc = {"hits": {"total": {"value": 1}, "hits": [{"_id": "0002168001-26-000001:primary_doc.xml", "_source": {"adsh": "0002168001-26-000001", "ciks": ["0002168001"], "items": ["06B"], "display_names": ["VectorOps, Inc."], "file_date": "2026-12-14"}}]}}
                return 200, {}, io.BytesIO(json.dumps(doc).encode("utf-8")).read, lambda: None
            return 200, {}, io.BytesIO(_make_xml()).read, lambda: None

        actor = _FakeActor(multi_tenant=False, batch_input={"daysBack": 14, "maxFilings": 5, "onlyNewFilings": True})
        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_batch_transport)
        diag1 = asyncio.run(run_apify_actor(actor=actor, client=client))
        self.assertEqual(diag1["totals"]["filings_delivered"], 1)
        self.assertEqual(actor.charges, [("filing_extracted", 1, None)])
        self.assertIn("RUN_DIAGNOSTICS.json", actor.kv_store)
        self.assertIn("FUNDING_REPORT.md", actor.kv_store)

        actor.pushed_items.clear()
        actor.charges.clear()
        diag2 = asyncio.run(run_apify_actor(actor=actor, client=client))
        self.assertEqual(diag2["totals"]["skipped_seen_accessions"], 1)
        self.assertEqual(diag2["totals"]["filings_delivered"], 0)
        self.assertEqual(actor.charges, [])

    def test_deterministic_mcpb_allowlist_and_server_json_sha256(self) -> None:
        from scripts.build_mcpb import FIXED_TIMESTAMP, build_mcpb_bytes

        proj_root = Path(__file__).resolve().parents[1]
        bytes_a, files_a, sha_a = build_mcpb_bytes(proj_root)
        bytes_b, files_b, sha_b = build_mcpb_bytes(proj_root)
        self.assertEqual(sha_a, sha_b)
        self.assertEqual(bytes_a, bytes_b)
        self.assertEqual(files_a, files_b)

        with zipfile.ZipFile(io.BytesIO(bytes_a), "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            self.assertTrue(all(info.date_time == FIXED_TIMESTAMP for info in infos))
            for forbidden in (".env", "server.json", "WAR_ROOM_SPEC", ".git/", ".venv/", "tests/", "dist/", "evidence/"):
                self.assertFalse(any(forbidden in n for n in names), msg=f"Unexpected {forbidden} in .mcpb: {names}")

        server_cfg = json.loads((proj_root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_cfg["packages"][0]["fileSha256"], sha_a)

    def test_publish_apify_ppe_dry_run_and_pure_ascii_readme(self) -> None:
        proj_root = Path(__file__).resolve().parents[1]
        readme = (proj_root / "README.md").read_text(encoding="utf-8")
        readme.encode("ascii")
        self.assertIn("Open Benchmark", readme)
        self.assertIn("uvx --from git+https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp sec-form-d-funding-signals-mcp", readme)

        proc = subprocess.run(
            [sys.executable, str(proj_root / "scripts" / "publish_apify_ppe.py"), "--dry-run"],
            cwd=str(proj_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertLessEqual(data["title_length"], 63)
        self.assertEqual(data["memory_mbytes"], 256)
        self.assertEqual(data["smoke_input"], {"daysBack": 14, "maxFilings": 5, "operatingCompaniesOnly": True})

    def test_per_filing_oversized_xml_isolated_and_candidate_url_rejects_traversal(self) -> None:
        self.assertEqual(build_xml_candidate_urls(["000111"], "../../etc/passwd"), [])
        self.assertEqual(build_xml_candidate_urls(["000111"], "000111-26-000001", "../secret.xml"), [])

        efts_url = build_efts_search_url(start_date=date(2026, 11, 30), end_date=date(2026, 12, 14), offset=0)
        efts_doc = {
            "hits": {
                "total": {"value": 2},
                "hits": [
                    {
                        "_id": "0002168001-26-000001:primary_doc.xml",
                        "_source": {"adsh": "0002168001-26-000001", "ciks": ["0002168001"], "items": ["06B"], "display_names": ["BigXmlCo, Inc."], "file_date": "2026-12-14"},
                    },
                    {
                        "_id": "0002168002-26-000001:primary_doc.xml",
                        "_source": {"adsh": "0002168002-26-000001", "ciks": ["0002168002"], "items": ["06B"], "display_names": ["GoodCo, Inc."], "file_date": "2026-12-14"},
                    },
                ],
            }
        }

        def _mixed_transport(url: str, headers: dict[str, str], timeout: float):
            if url == efts_url:
                return 200, {}, io.BytesIO(json.dumps(efts_doc).encode("utf-8")).read, lambda: None
            if "2168001" in url:
                # Exceeds 4MB compressed stream limit
                return 200, {}, io.BytesIO(b"A" * (5 * 1024 * 1024)).read, lambda: None
            return 200, {}, io.BytesIO(_make_xml(cik="0002168002", entity="GoodCo, Inc.")).read, lambda: None

        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_mixed_transport)
        res = extract_form_d_filings(days_back=14, max_filings=5, http_client=client, today_utc=date(2026, 12, 14), max_workers=2)
        self.assertEqual(res.stats.xml_fetch_errors, 1)
        self.assertEqual(len(res.filings), 1)
        self.assertEqual(res.filings[0]["clean_brand_name"], "GoodCo")

    def test_mcp_nan_min_offering_rejected_and_batch_null_inputs_handled(self) -> None:
        for bad_num in (float("nan"), float("inf")):
            err = handle_mcp_request(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "extract_sec_form_d_filings", "arguments": {"minOfferingUsd": bad_num}}}
            )
            self.assertEqual(err["error"]["code"], -32602)

        def _batch_transport(url: str, headers: dict[str, str], timeout: float):
            if "search-index" in url:
                return 200, {}, io.BytesIO(json.dumps({"hits": {"total": {"value": 0}, "hits": []}}).encode("utf-8")).read, lambda: None
            return 404, {}, io.BytesIO(b"").read, lambda: None

        actor = _FakeActor(multi_tenant=False, batch_input={"daysBack": None, "maxFilings": None, "minOfferingUsd": float("nan")})
        client = SecHttpClient(rate_limiter=TokenBucketRateLimiter(6.0, 3.0, sleeper=lambda _: None), transport=_batch_transport)
        diag = asyncio.run(run_apify_actor(actor=actor, client=client))
        self.assertEqual(diag["totals"]["filings_delivered"], 0)
        self.assertEqual(actor.charges, [])

    def test_apify_input_schema_array_editors_conform_to_apify_platform_rules(self) -> None:
        schema_path = Path(__file__).resolve().parent.parent / ".actor" / "input_schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        props = schema.get("properties") or {}
        self.assertEqual(props["securityTypes"]["editor"], "select")
        for prop_name, prop_cfg in props.items():
            if prop_cfg.get("type") == "array" and prop_cfg.get("editor") == "stringList":
                items = prop_cfg.get("items") or {}
                self.assertNotIn("enum", items, f"{prop_name}: Apify forbids items.enum when editor='stringList'")


if __name__ == "__main__":
    unittest.main()
