# fin-rules

An open, structured domain dataset covering global financial institutions, fintech platforms, and payment infrastructure — for DNS classification, egress policy research, firewall allowlisting, and educational reference.

## Architecture

This repository separates **atomic source data** from **compiled distribution artifacts**:

- `source/`: Human-maintained YAML files organized into a 4-layer category taxonomy:
  - **Layer 1 — Payment & KYC Infrastructure**: `payment-infra-global`, `payment-infra-us`, `payment-infra-eu`
  - **Layer 2 — Fintech & Payment Platforms**: `fintech-global`, `fintech-us`
  - **Layer 3 — Banking & Brokerage by Jurisdiction**: `bank-us`, `bank-hk`, `bank-sg`, `bank-uk`, `bank-eu`, `bank-jp`, `bank-au`, `bank-ca`, `bank-tw`, `broker-us`, `broker-hk`, `broker-sg`, `broker-global`
  - **Layer 4 — Cryptocurrency Exchanges**: `crypto-global`, `crypto-us`
- `config/`:
  - `bundles.yaml`: Defines `1 + N` bundle compositions (per-category bundles plus composite fiat bundles such as `finance-us`, `finance-hk`, `finance-sg`, `finance-uk`, `finance-eu`, and `finance-fiat-all`, as well as `*-verified` composite bundles that filter to `min_coverage: verified` entities: `finance-us-verified`, `finance-hk-verified`, `finance-sg-verified`, `finance-uk-verified`, `finance-eu-verified`, and `finance-fiat-verified`) and mutually exclusive jurisdiction groups (`banking-jurisdictions`, `broker-jurisdictions`, `crypto-jurisdictions`).
  - `denylist.yaml`: Two-tier guard against shared public CDN, cloud, and multi-tenant domains:
    - `block` (default): Any exact or suffix match on the domain or its subdomains fails CI validation.
    - `exact-only`: Suffix rules and exact rules on the root domain fail validation; only `exact` entries on a specific tenant subdomain (e.g., `pay.google.com`) are permitted.
  - `upstreams.yaml`: Public upstream datasets monitored for incremental reference.
- `src/`: TypeScript validation, suffix-trie deduplication, multi-format build pipeline, and discovery/maintenance scripts.
- `dist` branch (auto-published by GitHub Actions; never committed to `main`):
  - `plain/`: One domain per line (entities and bundles).
  - `formats/domainset/`: Leading-dot suffix list.
  - `formats/classical/`: Policy-free `DOMAIN-SUFFIX` / `DOMAIN` list.
  - `formats/mihomo/`: YAML `payload:` format.
  - `formats/sing-box/`: Rule-set JSON v2 source format.
  - `metadata/index.json`: Machine-readable index of all entities, bundles, and counts.

### Entity Coverage Tiers & Domain Metadata Schema

Each entity file in `source/<category>/<entity>.yaml` declares a required `coverage` tier and optional audit metadata:

- `coverage` (required): Audit completeness tier for the entity (`verified`, `partial`, or `stub`):
  - `verified`: Cross-apex dependencies (auth, API, static assets, 3DS, KYC) have been audited. Requires `audited_at` on the entity and both `role` and `provenance` on every domain entry. Included in `*-verified` bundles.
  - `partial`: Some auxiliary domains have been captured, but a full cross-apex audit has not been completed.
  - `stub`: Covers primary apex domain(s) only. Using `stub` entities for strict egress routing may cause IP splitting; prefer `*-verified` bundles when strict routing consistency is required.
- `audited_at` (required when `coverage: verified`): ISO date (`YYYY-MM-DD`) of the last coverage audit.
- `audit_note` (optional): Brief note summarizing audit scope, findings, or known gaps.

Each domain entry in `domains` supports optional provenance and classification metadata:

- `role`: Functional role of the domain (`primary`, `api`, `static`, `auth`, `3ds`, `kyc`, `legacy`, `shortlink`).
- `confidence`: Verification confidence level (`high`, `medium`, `low`).
- `verified_at`: ISO date (`YYYY-MM-DD`) when the domain ownership was last verified.
- `provenance`: Structured origin record with `method` (`official-docs`, `ct-log`, `upstream-dlc`, `upstream-list`, `csp`, `dns-spf`, `registry`, `manual`) and `ref` (verifiable reference URL or identifier).

## Non-Goals

- **No shared public CDN / cloud domains**: Domains such as `cloudfront.net`, `amazonaws.com`, `akamaiedge.net`, `cloudflare.com`, or `googleapis.com` are strictly governed by `config/denylist.yaml` (`block` or `exact-only`). Only institution-owned brand or dedicated asset domains are included.
- **No pure financial media or market quote sites**: News and quote portals (e.g., Bloomberg, Yahoo Finance, TradingView) are out of scope.
- **Policy-free outputs**: All generated lists contain only domain entries without embedded routing policies or client-specific configuration templates.

## Development

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm validate
pnpm build
```

Discovery and maintenance commands:

```bash
pnpm check:dns         # Verify DNS resolution for all source domains
pnpm check:upstream    # Diff against configured public upstream datasets
pnpm discover:passive  # Discover candidate domains via passive DNS / SPF / CSP signals
pnpm discover:ct       # Discover candidate domains via Certificate Transparency logs
pnpm check:diff        # Inspect domain diffs across builds or branches
```

## Contributing

Contributions are welcome via Pull Requests or the Domain Submission issue template. Please include a publicly verifiable reference (official website, developer documentation, or TLS certificate subject) for any newly added domain.

## Disclaimer

This dataset is compiled from publicly available internet records, official documentation, and open-source community references. It is provided "as is" without warranty of any kind and has no affiliation with any financial institution listed.
