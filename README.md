<p align="center">
  <img src="https://raw.githubusercontent.com/tuan10208-prog/sec-form-d-funding-signals-mcp/main/assets/icon.png" alt="SEC EDGAR Form D Startup Funding Leads & Signals MCP icon" width="96" height="96" />
</p>

# SEC EDGAR Form D Startup Funding Leads & Signals MCP (`aurelia-labs/sec-form-d-funding-signals-mcp`)

Extract real-time SEC EDGAR Form D and Form D/A startup funding leads via **100% pure-HTTP Python** (`256MB` RAM, zero browser or proxy overhead) - available both as a **100% free MIT local stdio MCP server / CLI** and an optional **Apify Pay-Per-Event & Multi-Tenant Standby `/mcp`** Actor.

---

## Key Capabilities & Pure-HTTP SEC EDGAR Architecture

- **IPv4-First SEC EDGAR Transport (`src/sec_http.py`):**
  - Resolves DNS targets with `AF_INET` (IPv4) strictly ordered ahead of `AF_INET6` to eliminate 20-second IPv6 blackholes on `www.sec.gov` and `efts.sec.gov`, using `certifi` TLS and a strict SEC hostname allowlist (`efts.sec.gov`, `www.sec.gov`, `data.sec.gov`).
  - Enforces a global thread-safe Token Bucket rate limiter (`<= 6.0 req/s`, burst `3`), 4 MB compressed / 8 MB decompressed stream caps, and an SEC fair-access User-Agent guard defaulting to `AureliaFormDMonitor/1.0 (ops@aurelia-labs.dev)` while rejecting `@users.noreply.github.com` strings that trigger SEC WAF HTTP 403.
- **XXE-Safe X0708 XML Parser (`src/sec_parser.py`):**
  - Pre-filters every XML payload to reject `<!DOCTYPE` and `<!ENTITY` declarations (XXE / Billion Laughs defense) before parsing with `xml.etree.ElementTree`.
  - Parses all 6 monetary paths (`totalOfferingAmount`, `totalAmountSold`, `totalRemaining`, `salesCommissions/dollarAmount`, `findersFees/dollarAmount`, `minimumInvestmentAccepted`) through `_parse_sec_amount_or_indefinite` so `"Indefinite"` rounds (`is_indefinite_offering: true`, `round_progress_pct: null`) never throw `ValueError`.
  - Extracts nested `primaryIssuer/yearOfInc` (`year_of_inc` + `year_of_inc_status`: `within_five_years`, `over_five_years`, `yet_to_be_formed`), `dateOfFirstSale` (`date_of_first_sale` vs `first_sale_yet_to_occur`), `revenueRange`, `totalNumberAlreadyInvested`, `federalExemptionsExclusions` (`06b`/`06c`), and detects YC SAFE rounds (`is_safe_round: true` from `isSecurityToBeAcquiredType == "true"` or `SAFE` / `Simple Agreement for Future Equity` in `descriptionOfOtherType`).
- **EFTS Push-Down, Early 3C/SPV Filtering & D/A Raise Deltas (`src/edgar_client.py`):**
  - Pushes `states` (`locationCodes`), `cik` (`ciks`), and `query` (`q`) directly down to `https://efts.sec.gov/LATEST/search-index` with `from=0, 100...` pagination.
  - When `operatingCompaniesOnly=true` (default), drops `3C*` pooled funds and SPV/Series/Feeder/DST names early on EFTS JSON `_source` (cutting `>50%` of XML fetches) and drops `Pooled Investment Fund`, `Residential`, `Commercial`, and `Other Real Estate` post-XML while preserving `Other`, `Computers`, `Other Technology`, `Biotechnology`, `Health Care`, `Other Health Care`, `Business Services`, `Telecommunications`, and `Banking & Financial Services`.
  - Resolves XML URLs via `int(ciks[0])` with automatic fallback across `ciks[1:]` on HTTP 404, fetches concurrently under `BoundedSemaphore(4)`, and for Form `D/A` filings fetches `previousAccessionNumber` (fail-soft `null` on 404) to compute `amount_sold_delta_usd`.

---

## Hard Founder Residential PII Safeguards

1. **Strict Related-Person Address Drop:** On `relatedPersonsList/relatedPersonInfo`, `street1`, `street2`, and `zipCode` are **100% dropped** with no opt-in override; only `full_name`, `relationships`, `title`, `city`, and `state_or_country` are emitted.
2. **Residential HQ & Phone Redaction:** Normalizes `primaryIssuer/issuerAddress/street1` against every `relatedPersonAddress/street1` (`norm_addr()` plus C/O and USPS street canonicalization). Whenever the issuer address matches a related person and `street1 + street2` does not match pure commercial office tokens (`suite|ste|floor|fl|bldg|building|tower|plaza`) or contains residential apartment indicators (`apt|apartment|ph`), the extractor sets `residential_hq_redacted: true` and redacts `issuer_street`, `issuer_zip`, and `issuer_phone` to `null`.

---

## Downstream B2B Workflow (#6 -> #5 -> #2)

Every extracted startup record includes `clean_brand_name` (legal suffixes such as `, Inc.`, `LLC`, `Corp.`, `Ltd Liability Co` stripped) plus `b2b_pipeline_next_steps` to chain directly into the AURELIA B2B pipeline:

1. **Actor #6 (`aurelia-labs/sec-form-d-funding-signals-mcp`):** Discover newly funded operating startups, YC SAFE rounds, and D/A raise deltas from SEC EDGAR.
2. **Actor #5 (`aurelia-labs/b2b-domain-lead-enricher-mcp`):** Resolve each startup's domain from `clean_brand_name` and call `enrich_b2b_domains` for verified role emails, MX/SPF/DMARC authority, and 150+ tech stack signals.
3. **Actor #2 (`aurelia-labs/ats-hiring-signals-mcp`):** Monitor newly funded startups' Greenhouse, Lever, Ashby, and Workday job boards for post-funding hiring velocity.

---

## Pay-Per-Event (PPE) Pricing - Optional Apify Cloud Hosting

> **Free MIT Local Edition vs. Optional Cloud:** Local **stdio MCP** (`uvx` or `python -m src.mcp_server`) and the **local CLI** (`python -m src.main`) are **100% free and open-source under the [MIT License](https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp/blob/main/LICENSE)** with zero credits required. Hosted **Apify Store** execution ([`apify.com/aurelia-labs/sec-form-d-funding-signals-mcp`](https://apify.com/aurelia-labs/sec-form-d-funding-signals-mcp)) bills per event as declared in [`.actor/pay_per_event.json`](https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp/blob/main/.actor/pay_per_event.json):

| Event | Tier | Price (USD) | Role | When Billed |
|---|---|---:|---|---|
| `apify-actor-start` | All tiers | `$0.00005` | Platform startup (batch) | Managed automatically by Apify on batch Actor startup (never manually charged in code). |
| `filing_extracted` | `FREE` | `$0.0025` | **Primary Event** | Per matched Form D / D/A filing extracted and delivered. |
| `filing_extracted` | `BRONZE` | `$0.002` | **Primary Event** | Automatic 20.0% volume/tier discount for Apify Bronze subscribers. |
| `filing_extracted` | `SILVER` | `$0.0018` | **Primary Event** | Automatic 28.0% volume/tier discount for Apify Silver subscribers. |
| `filing_extracted` | `GOLD` | `$0.0015` | **Primary Event** | Automatic 40.0% volume/tier discount for Apify Gold+ subscribers. |

> **Zero-Charge Fairness:** Filtered 3C funds, SPVs, real estate entities, and runs with zero matching filings incur `$0.00`. `Charge-Before-Deliver` settles only extracted filings and redacts fields for any record exceeding `ACTOR_MAX_TOTAL_CHARGE_USD`.

---

## Quick Start: Local Free MCP (`stdio`), Local CLI & Remote Standby `/mcp`

### 1. Local JSON-RPC 2.0 `stdio` MCP (`uvx`, `.mcpb`, or `python`) - Free (MIT)

Run directly from GitHub in one command with `uvx` (zero manual cloning):

```bash
uvx --from git+https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp sec-form-d-funding-signals-mcp
```

Or install the deterministic desktop bundle (`sec-form-d-funding-signals-mcp.mcpb`) from [GitHub Releases v1.0.0](https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp/releases/download/v1.0.0/sec-form-d-funding-signals-mcp.mcpb), or configure `uvx` in your MCP client JSON:

```json
{
  "mcpServers": {
    "sec-form-d-funding-signals": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp.git",
        "sec-form-d-funding-signals-mcp"
      ]
    }
  }
}
```

Or run directly from a local checkout:

```json
{
  "mcpServers": {
    "sec-form-d-funding-signals": {
      "command": "python",
      "args": ["-m", "src.mcp_server"]
    }
  }
}
```

### 2. Free 0-Credit Local CLI (`python -m src.main`)

```bash
# Default 14-day startup Form D leads (3C funds & SPVs filtered out)
python -m src.main --days-back 14 --max-filings 10 --states CA NY

# Filter specifically for YC SAFE / convertible rounds
python -m src.main --days-back 30 --security-types safe --max-filings 15

# Run local HTTP MCP server on port 4321
python -m src.main --standby --port 4321
```

### 3. Remote Streamable HTTP MCP (Apify Multi-Tenant Standby `/mcp`) - Optional Cloud

Exposes **1 tool** (`extract_sec_form_d_filings`, `1..25` filings per call, `45s` budget, stateless with zero KVS/Dataset overhead):

```json
{
  "mcpServers": {
    "apify-sec-form-d-funding-signals": {
      "url": "https://mcp.apify.com?tools=aurelia-labs/sec-form-d-funding-signals-mcp"
    }
  }
}
```

### 4. Scheduled Batch Mode (`onlyNewFilings: true`)

In Single-Tenant batch mode, set `"onlyNewFilings": true` (using Named KV Store `sec-form-d-seen-filings`) so scheduled daily runs skip previously delivered accession numbers and emit only newly filed startup Form D / D/A rounds.

---

## Open Benchmark

Measured locally on `v1.0.0` via [`scripts/smoke_live.py`](https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp/blob/main/scripts/smoke_live.py) against live `efts.sec.gov` and `www.sec.gov` (`2026-11-30` to `2026-12-14`, `operatingCompaniesOnly=true`, IPv4-first transport, zero browser or proxy overhead):

- **Stdio MCP cold start (`initialize` + `tools/list`):** `0.217s`
- **5-filing smoke wall time (`daysBack=14`, `maxFilings=5`):** `1.44s` (`51/100` 3C/SPV hits dropped early on EFTS JSON; only `10` XML fetches needed)
- **15-filing operating-company batch wall time (`daysBack=14`, `maxFilings=15`):** `3.826s` (`1` SAFE round, `2` Indefinite offerings, `2` D/A amendments, `3` residential HQs redacted)
- **Peak OS working-set RAM (`PeakWorkingSetSize`):** `32.6 MB` (within `256 MB` Apify Standby container limit)

| Accession | Type | Entity | Brand Name | State | Industry | Offering (USD) | Sold (USD) | Residential Redacted |
|---|---|---|---|---|---|---:|---:|---|
| `0002169986-26-000001` | `D` | `Nevermore UK Production Ltd Liability Co` | `Nevermore UK Production` | `NY` | `Other` | `760000` | `0` | `true` |
| `0002169589-26-000001` | `D` | `NeuroVance Deep TMS LLC` | `NeuroVance Deep TMS` | `CA` | `Business Services` | `300000` | `150000` | `true` |
| `0002168396-26-000001` | `D` | `Alita Technologies, Inc.` | `Alita Technologies` | `SC` | `Other Technology` | `3500000` | `2520619` | `false` |
| `0002167775-26-000001` | `D` | `CCP Vancouver Oak Creek, LLC` | `CCP Vancouver Oak Creek` | `UT` | `Other` | `15750000` | `15050000` | `false` |
| `0002161617-26-000001` | `D` | `EarlySignal Diagnostics, Inc.` | `EarlySignal Diagnostics` | `CA` | `Other Health Care` | `1500000` | `0` | `false` |
