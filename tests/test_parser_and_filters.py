#!/usr/bin/env python3
"""Offline tests for XXE defense, X0708 Form D parsing, Indefinite/SAFE rounds, SPV filtering & founder PII."""

from __future__ import annotations

import textwrap
import unittest

from src.sec_parser import (
    UnsafeXmlError,
    _parse_sec_amount_or_indefinite,
    clean_brand_name,
    is_early_spv_or_fund_hit,
    is_excluded_operating_company,
    norm_addr,
    parse_form_d_xml,
    parse_sec_xml_safe,
)


def _sample_xml(
    *,
    submission_type: str = "D",
    entity_name: str = "Acme Robotics, Inc.",
    issuer_s1: str = "548 Market St",
    issuer_s2: str | None = "Suite 4100",
    issuer_phone: str = "415-555-0199",
    yoi_block: str = "<withinFiveYears>true</withinFiveYears><value>2024</value>",
    rp_blocks: str = """
        <relatedPersonInfo>
            <relatedPersonName><firstName>Jane</firstName><lastName>Doe</lastName></relatedPersonName>
            <relatedPersonAddress>
                <street1>99 Oak Ave</street1><street2>Apt 3G</street2>
                <city>San Francisco</city><stateOrCountry>CA</stateOrCountry><zipCode>94110</zipCode>
            </relatedPersonAddress>
            <relatedPersonRelationshipList><relationship>Executive Officer</relationship><relationship>Director</relationship></relatedPersonRelationshipList>
            <relationshipClarification>CEO</relationshipClarification>
        </relatedPersonInfo>
    """,
    industry: str = "Computers",
    exemptions: str = "<item>06b</item>",
    amendment_block: str = "<isAmendment>false</isAmendment>",
    dofs_block: str = "<value>2026-12-01</value>",
    sec_block: str = "<isEquityType>true</isEquityType>",
    min_inv: str = "25000",
    tot_off: str = "5000000",
    tot_sold: str = "1500000",
    tot_rem: str = "3500000",
    sales_comm: str = "0",
    finders_fee: str = "0",
    revenue: str = "$1 - $1,000,000",
    investors: str = "7",
) -> str:
    s2_xml = f"<street2>{issuer_s2}</street2>" if issuer_s2 is not None else ""
    return textwrap.dedent(
        f"""\
        <?xml version="1.0"?>
        <edgarSubmission>
          <schemaVersion>X0708</schemaVersion>
          <submissionType>{submission_type}</submissionType>
          <primaryIssuer>
            <cik>0002168001</cik>
            <entityName>{entity_name}</entityName>
            <issuerAddress>
              <street1>{issuer_s1}</street1>
              {s2_xml}
              <city>San Francisco</city>
              <stateOrCountry>CA</stateOrCountry>
              <zipCode>94104</zipCode>
            </issuerAddress>
            <issuerPhoneNumber>{issuer_phone}</issuerPhoneNumber>
            <jurisdictionOfInc>DE</jurisdictionOfInc>
            <entityType>Corporation</entityType>
            <yearOfInc>{yoi_block}</yearOfInc>
          </primaryIssuer>
          <relatedPersonsList>{rp_blocks}</relatedPersonsList>
          <offeringData>
            <industryGroup><industryGroupType>{industry}</industryGroupType></industryGroup>
            <issuerSize><revenueRange>{revenue}</revenueRange></issuerSize>
            <federalExemptionsExclusions>{exemptions}</federalExemptionsExclusions>
            <typeOfFiling>
              <newOrAmendment>{amendment_block}</newOrAmendment>
              <dateOfFirstSale>{dofs_block}</dateOfFirstSale>
            </typeOfFiling>
            <durationOfOffering><moreThanOneYear>false</moreThanOneYear></durationOfOffering>
            <typesOfSecuritiesOffered>{sec_block}</typesOfSecuritiesOffered>
            <minimumInvestmentAccepted>{min_inv}</minimumInvestmentAccepted>
            <offeringSalesAmounts>
              <totalOfferingAmount>{tot_off}</totalOfferingAmount>
              <totalAmountSold>{tot_sold}</totalAmountSold>
              <totalRemaining>{tot_rem}</totalRemaining>
            </offeringSalesAmounts>
            <investors>
              <hasNonAccreditedInvestors>false</hasNonAccreditedInvestors>
              <totalNumberAlreadyInvested>{investors}</totalNumberAlreadyInvested>
            </investors>
            <salesCommissionsFindersFees>
              <salesCommissions><dollarAmount>{sales_comm}</dollarAmount></salesCommissions>
              <findersFees><dollarAmount>{finders_fee}</dollarAmount></findersFees>
            </salesCommissionsFindersFees>
          </offeringData>
        </edgarSubmission>"""
    ).lstrip()


class ParserAndFiltersTests(unittest.TestCase):
    def test_xxe_rejects_doctype_declaration(self) -> None:
        with self.assertRaises(UnsafeXmlError):
            parse_form_d_xml('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><edgarSubmission/>')
        with self.assertRaises(UnsafeXmlError):
            parse_sec_xml_safe("<!doctype edgarSubmission><edgarSubmission/>")

    def test_xxe_rejects_entity_null_byte_and_wrong_root(self) -> None:
        for raw in (
            "<?xml version='1.0'?><!  ENTITY lol 'lol'><edgarSubmission/>",
            b"<edgarSubmission>\x00</edgarSubmission>",
            b"   ",
            "<wrongRoot/>",
        ):
            with self.assertRaises(UnsafeXmlError, msg=repr(raw)[:60]):
                parse_form_d_xml(raw)

    def test_parse_sec_amount_or_indefinite_handles_strings_and_numbers(self) -> None:
        self.assertEqual(_parse_sec_amount_or_indefinite("Indefinite"), (None, True))
        self.assertEqual(_parse_sec_amount_or_indefinite("  indefinite "), (None, True))
        self.assertEqual(_parse_sec_amount_or_indefinite("760000"), (760000, False))
        self.assertEqual(_parse_sec_amount_or_indefinite("$1,250,000.50"), (1250000.5, False))
        self.assertEqual(_parse_sec_amount_or_indefinite("N/A"), (None, False))
        self.assertEqual(_parse_sec_amount_or_indefinite(None), (None, False))
        self.assertEqual(_parse_sec_amount_or_indefinite("garbage"), (None, False))

    def test_dual_indefinite_offering_and_remaining_fields(self) -> None:
        xml_indef = _sample_xml(
            tot_off="Indefinite",
            tot_sold="1925000",
            tot_rem="Indefinite",
            min_inv="Indefinite",
            sales_comm="Indefinite",
            finders_fee="Indefinite",
        )
        rec = parse_form_d_xml(xml_indef, accession_number="0001-26-000001")
        self.assertTrue(rec["is_indefinite_offering"])
        self.assertIsNone(rec["total_offering_amount_usd"])
        self.assertIsNone(rec["total_remaining_usd"])
        self.assertIsNone(rec["minimum_investment_usd"])
        self.assertIsNone(rec["sales_commissions_usd"])
        self.assertIsNone(rec["finders_fees_usd"])
        self.assertIsNone(rec["round_progress_pct"])
        self.assertEqual(rec["total_amount_sold_usd"], 1925000)

    def test_finite_round_progress_and_all_six_dollar_fields(self) -> None:
        rec = parse_form_d_xml(
            _sample_xml(tot_off="5000000", tot_sold="1500000", tot_rem="3500000", min_inv="50000", sales_comm="12000", finders_fee="8000")
        )
        self.assertFalse(rec["is_indefinite_offering"])
        self.assertEqual(rec["round_progress_pct"], 30.0)
        self.assertEqual(rec["minimum_investment_usd"], 50000)
        self.assertEqual(rec["sales_commissions_usd"], 12000)
        self.assertEqual(rec["finders_fees_usd"], 8000)

    def test_year_of_inc_within_five_years_nested_value(self) -> None:
        rec = parse_form_d_xml(_sample_xml(yoi_block="<withinFiveYears>true</withinFiveYears><value>2024</value>"))
        self.assertEqual(rec["year_of_inc"], 2024)
        self.assertEqual(rec["year_of_inc_status"], "within_five_years")

    def test_year_of_inc_over_five_years_and_yet_to_be_formed(self) -> None:
        rec_over = parse_form_d_xml(_sample_xml(yoi_block="<overFiveYears>true</overFiveYears>"))
        self.assertIsNone(rec_over["year_of_inc"])
        self.assertEqual(rec_over["year_of_inc_status"], "over_five_years")

        rec_ytf = parse_form_d_xml(_sample_xml(yoi_block="<yetToBeFormed>true</yetToBeFormed>"))
        self.assertIsNone(rec_ytf["year_of_inc"])
        self.assertEqual(rec_ytf["year_of_inc_status"], "yet_to_be_formed")

    def test_date_of_first_sale_value_vs_yet_to_occur(self) -> None:
        r_val = parse_form_d_xml(_sample_xml(dofs_block="<value>2026-02-25</value>"))
        self.assertEqual(r_val["date_of_first_sale"], "2026-02-25")
        self.assertFalse(r_val["first_sale_yet_to_occur"])

        r_yt = parse_form_d_xml(_sample_xml(dofs_block="<yetToOccur>true</yetToOccur>"))
        self.assertIsNone(r_yt["date_of_first_sale"])
        self.assertTrue(r_yt["first_sale_yet_to_occur"])

    def test_revenue_investors_and_federal_exemptions(self) -> None:
        rec = parse_form_d_xml(_sample_xml(revenue="$1,000,001 - $5,000,000", investors="18", exemptions="<item>06c</item>"))
        self.assertEqual(rec["revenue_range"], "$1,000,001 - $5,000,000")
        self.assertEqual(rec["total_investors_count"], 18)
        self.assertEqual(rec["federal_exemptions"], ["06c"])

    def test_yc_safe_detected_via_security_to_be_acquired_flag(self) -> None:
        r_acq = parse_form_d_xml(_sample_xml(sec_block="<isSecurityToBeAcquiredType>true</isSecurityToBeAcquiredType>"))
        self.assertTrue(r_acq["is_safe_round"])
        self.assertIn("safe", r_acq["security_types"])

    def test_yc_safe_detected_via_description_of_other_type(self) -> None:
        r_safe = parse_form_d_xml(_sample_xml(sec_block="<isOtherType>true</isOtherType><descriptionOfOtherType>SAFE</descriptionOfOtherType>"))
        self.assertTrue(r_safe["is_safe_round"])
        self.assertIn("safe", r_safe["security_types"])

        r_long = parse_form_d_xml(_sample_xml(sec_block="<isOtherType>true</isOtherType><descriptionOfOtherType>Simple Agreement for Future Equity (SAFE)</descriptionOfOtherType>"))
        self.assertTrue(r_long["is_safe_round"])

    def test_non_safe_debt_and_option_warrant_classification(self) -> None:
        r_note = parse_form_d_xml(_sample_xml(sec_block="<isDebtType>true</isDebtType><isOptionToAcquireType>true</isOptionToAcquireType><isOtherType>true</isOtherType><descriptionOfOtherType>Convertible Promissory Note</descriptionOfOtherType>"))
        self.assertFalse(r_note["is_safe_round"])
        self.assertIn("debt", r_note["security_types"])
        self.assertIn("option_warrant", r_note["security_types"])
        self.assertNotIn("safe", r_note["security_types"])

    def test_early_source_filter_drops_3c_exemptions(self) -> None:
        for code in ("3C", "3C.1", "3C.5", "3C.7"):
            dropped, _ = is_early_spv_or_fund_hit({"items": ["06B", code], "display_names": ["Alpha Capital LP"]})
            self.assertTrue(dropped, msg=code)

    def test_early_source_filter_drops_spv_series_feeder_dst_names(self) -> None:
        for name in (
            "AngelList-XYZ, a series of AngelList Fund LLC (CIK 0001234)",
            "Acme Series 2026 LLC",
            "Beta Co-Invest LP",
            "Gamma Feeder Fund",
            "Delta Master Fund",
            "Oakwood Properties, DST",
        ):
            dropped, _ = is_early_spv_or_fund_hit({"items": ["06B"], "display_names": [name]})
            self.assertTrue(dropped, msg=name)

        kept, _ = is_early_spv_or_fund_hit({"items": ["06B"], "display_names": ["Alita Technologies, Inc. (CIK 0002168396)"]})
        self.assertFalse(kept)

    def test_post_xml_filter_drops_pooled_and_real_estate_only(self) -> None:
        for excl_ind in ("Pooled Investment Fund", "Residential", "Commercial", "Other Real Estate"):
            rec = parse_form_d_xml(_sample_xml(industry=excl_ind))
            dropped, _ = is_excluded_operating_company(rec)
            self.assertTrue(dropped, msg=excl_ind)

    def test_post_xml_filter_keeps_tech_other_biotech_health_business_telecom_banking(self) -> None:
        for keep_ind in (
            "Other",
            "Computers",
            "Other Technology",
            "Biotechnology",
            "Health Care",
            "Other Health Care",
            "Business Services",
            "Telecommunications",
            "Banking &amp; Financial Services",
        ):
            rec = parse_form_d_xml(_sample_xml(industry=keep_ind))
            dropped, _ = is_excluded_operating_company(rec)
            self.assertFalse(dropped, msg=keep_ind)

    def test_related_persons_hard_drop_street1_street2_zip(self) -> None:
        rec = parse_form_d_xml(_sample_xml())
        rp = rec["related_persons"][0]
        self.assertEqual(rp["full_name"], "Jane Doe")
        self.assertEqual(rp["relationships"], ["Executive Officer", "Director"])
        self.assertEqual(rp["title"], "CEO")
        self.assertEqual(rp["city"], "San Francisco")
        self.assertEqual(rp["state_or_country"], "CA")
        for forbidden_key in ("street1", "street2", "zipCode", "zip_code"):
            self.assertNotIn(forbidden_key, rp)

    def test_residential_apt_3g_redacts_both_street_and_phone(self) -> None:
        self.assertEqual(norm_addr("99 Oak Ave., Apt #3G"), "99oakaveapt3g")
        rec = parse_form_d_xml(_sample_xml(issuer_s1="99 Oak Ave.", issuer_s2="Apt 3G", issuer_phone="415-555-8888"))
        self.assertTrue(rec["residential_hq_redacted"])
        self.assertIsNone(rec["issuer_street"])
        self.assertIsNone(rec["issuer_zip"])
        self.assertIsNone(rec["issuer_phone"])
        self.assertEqual(rec["issuer_city"], "San Francisco")

    def test_residential_care_of_and_penthouse_redacts_street_and_phone(self) -> None:
        rec_co = parse_form_d_xml(
            _sample_xml(
                issuer_s1="C/O REEDY 155 WEST 68TH ST",
                issuer_s2="APT 206",
                issuer_phone="646-265-4946",
                rp_blocks="""
                <relatedPersonInfo>
                    <relatedPersonName><firstName>Michelle</firstName><lastName>Reedy</lastName></relatedPersonName>
                    <relatedPersonAddress>
                        <street1>155 W 68th St</street1><street2>Apt 206</street2>
                        <city>New York</city><stateOrCountry>NY</stateOrCountry><zipCode>10023</zipCode>
                    </relatedPersonAddress>
                    <relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>
                </relatedPersonInfo>
                """,
            )
        )
        self.assertTrue(rec_co["residential_hq_redacted"])
        self.assertIsNone(rec_co["issuer_street"])
        self.assertIsNone(rec_co["issuer_phone"])

        rec_ph = parse_form_d_xml(_sample_xml(issuer_s1="99 Oak Ave", issuer_s2="PH 4", issuer_phone="415-555-1234"))
        self.assertTrue(rec_ph["residential_hq_redacted"])
        self.assertIsNone(rec_ph["issuer_phone"])

    def test_commercial_suite_and_tower_preserve_issuer_street_and_phone(self) -> None:
        rec = parse_form_d_xml(
            _sample_xml(
                issuer_s1="760 SW Ninth Ave.",
                issuer_s2="Suite 2250",
                issuer_phone="503-555-0100",
                rp_blocks="""
                <relatedPersonInfo>
                    <relatedPersonName><firstName>Eric</firstName><lastName>Rosenfeld</lastName></relatedPersonName>
                    <relatedPersonAddress>
                        <street1>760 SW Ninth Avenue</street1><street2>Suite 2250</street2>
                        <city>Portland</city><stateOrCountry>OR</stateOrCountry><zipCode>97205</zipCode>
                    </relatedPersonAddress>
                    <relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>
                </relatedPersonInfo>
                """,
            )
        )
        self.assertFalse(rec["residential_hq_redacted"])
        self.assertIn("Suite 2250", rec["issuer_street"])
        self.assertEqual(rec["issuer_phone"], "503-555-0100")

    def test_split_street1_street2_and_plaza_blvd_residential_redaction(self) -> None:
        # Issuer combines street1="99 Oak Ave, Apt 3G" while relatedPerson splits street1/street2
        rec_split1 = parse_form_d_xml(
            _sample_xml(issuer_s1="99 Oak Ave, Apt 3G", issuer_s2=None, issuer_phone="415-555-7777")
        )
        self.assertTrue(rec_split1["residential_hq_redacted"])
        self.assertIsNone(rec_split1["issuer_street"])
        self.assertIsNone(rec_split1["issuer_phone"])

        # Issuer splits street1/street2 while relatedPerson combines them, on "100 Plaza Blvd"
        rec_split2 = parse_form_d_xml(
            _sample_xml(
                issuer_s1="100 Plaza Blvd",
                issuer_s2="Apt 3G",
                issuer_phone="415-555-6666",
                rp_blocks="""
                <relatedPersonInfo>
                    <relatedPersonName><firstName>Pat</firstName><lastName>Kim</lastName></relatedPersonName>
                    <relatedPersonAddress>
                        <street1>100 Plaza Blvd, Apt 3G</street1>
                        <city>San Francisco</city><stateOrCountry>CA</stateOrCountry><zipCode>94105</zipCode>
                    </relatedPersonAddress>
                    <relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>
                </relatedPersonInfo>
                """,
            )
        )
        self.assertTrue(rec_split2["residential_hq_redacted"])
        self.assertIsNone(rec_split2["issuer_phone"])

        # True commercial building ("100 Tower Plaza, Floor 12") stays unredacted
        rec_tower = parse_form_d_xml(
            _sample_xml(
                issuer_s1="100 Tower Plaza",
                issuer_s2="Floor 12",
                issuer_phone="415-555-9999",
                rp_blocks="""
                <relatedPersonInfo>
                    <relatedPersonName><firstName>Pat</firstName><lastName>Kim</lastName></relatedPersonName>
                    <relatedPersonAddress>
                        <street1>100 Tower Plaza</street1><street2>Floor 12</street2>
                        <city>San Francisco</city><stateOrCountry>CA</stateOrCountry><zipCode>94105</zipCode>
                    </relatedPersonAddress>
                    <relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>
                </relatedPersonInfo>
                """,
            )
        )
        self.assertFalse(rec_tower["residential_hq_redacted"])
        self.assertEqual(rec_tower["issuer_phone"], "415-555-9999")

    def test_clean_brand_name_and_b2b_pipeline_links(self) -> None:
        self.assertEqual(clean_brand_name("Alita Technologies, Inc."), "Alita Technologies")
        self.assertEqual(clean_brand_name("Salon DAO LLC"), "Salon DAO")
        self.assertEqual(clean_brand_name("Nevermore UK Production Ltd Liability Co"), "Nevermore UK Production")
        self.assertEqual(clean_brand_name("Linear Orbit Corp."), "Linear Orbit")
        self.assertEqual(clean_brand_name("Anthropic PBC"), "Anthropic")

        rec = parse_form_d_xml(_sample_xml(entity_name="HyperScale AI, Inc."))
        self.assertEqual(rec["clean_brand_name"], "HyperScale AI")
        self.assertEqual(rec["b2b_pipeline_next_steps"]["step_1_domain_enrichment"]["actor"], "aurelia-labs/b2b-domain-lead-enricher-mcp")
        self.assertEqual(rec["b2b_pipeline_next_steps"]["step_2_hiring_signals"]["actor"], "aurelia-labs/ats-hiring-signals-mcp")


if __name__ == "__main__":
    unittest.main()
