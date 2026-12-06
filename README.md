# fin-rules

An open, structured domain dataset covering global financial institutions, fintech platforms, and payment infrastructure — for DNS classification, egress policy research, firewall allowlisting, and educational reference.

## Architecture

This repository separates **atomic source data** from **compiled distribution artifacts**:

- `source/`: Human-maintained YAML files organized by category and jurisdiction (`payment-infra`, `fintech`, `bank-us`, `broker-us`, `bank-hk`, `bank-sg`, `crypto-global`, `crypto-us`).
- `config/`:
  - `bundles.yaml`: Defines `1 + N` bundle compositions (individual category lists + composite fiat lists such as `finance-us` and `finance-fiat-all`) and mutually exclusive jurisdiction groups.
  - `denylist.yaml`: Shared public CDN and cloud infrastructure domains blocked by CI.
  - `upstreams.yaml`: Public upstream datasets monitored for incremental reference.
- `src/`: TypeScript validation, suffix-trie deduplication, multi-format build pipeline, and maintenance scripts.
- `dist` branch (auto-published by GitHub Actions; never committed to `main`):
  - `plain/`: One domain per line (entities and bundles).
  - `formats/domainset/`: Leading-dot suffix list.
  - `formats/classical/`: Policy-free `DOMAIN-SUFFIX` / `DOMAIN` list.
  - `formats/mihomo/`: YAML `payload:` format.
  - `formats/sing-box/`: Rule-set JSON v2 source format.
  - `metadata/index.json`: Machine-readable index of all entities, bundles, and counts.

## Non-Goals

- **No shared public CDN / cloud domains**: Domains such as `cloudfront.net`, `amazonaws.com`, `akamaiedge.net`, `cloudflare.com`, or `googleapis.com` are strictly blocked by `config/denylist.yaml`. Only institution-owned brand or dedicated asset domains are included.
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

Maintenance checks:

```bash
pnpm check:dns
pnpm check:upstream
```

## Contributing

Contributions are welcome via Pull Requests or the Domain Submission issue template. Please include a publicly verifiable reference (official website, developer documentation, or TLS certificate subject) for any newly added domain.

## Disclaimer

This dataset is compiled from publicly available internet records, official documentation, and open-source community references. It is provided "as is" without warranty of any kind and has no affiliation with any financial institution listed.
