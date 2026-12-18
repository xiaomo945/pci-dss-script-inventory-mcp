# PCI DSS v4.0.1 Script Inventory & EOL Auditor (Pay-Per-Event + MCP Server)

[![Glama MCP Server](https://glama.ai/mcp/servers/xiaomo945/pci-dss-script-inventory-mcp/badges/score.svg)](https://glama.ai/mcp/servers/xiaomo945/pci-dss-script-inventory-mcp)

> 🔍 **Glama MCP Listing & Inspector**: Browse tool schemas, inspect quality checks, or test live via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on [https://glama.ai/mcp/servers/xiaomo945/pci-dss-script-inventory-mcp](https://glama.ai/mcp/servers/xiaomo945/pci-dss-script-inventory-mcp).

Zero-Playwright deterministic Apify Actor & Model Context Protocol (MCP) server for **PCI DSS v4.0.1** compliance automation:

- **Requirement 6.4.3**: Extracts all external `<script src="...">` and inline `<script>` elements from payment/checkout HTML, flags missing Subresource Integrity (`integrity="sha384-..."`), flags HTTP script loads, and flags unauthorized trackers (Google Tag Manager, Meta Pixel, Hotjar, Intercom) outside pre-approved payment hostnames.
- **Requirement 11.6.1**: Audits `Content-Security-Policy` headers for `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*` in `script-src`, missing policy directives, and missing `report-uri` / `report-to` alerting.
- **Requirement 12.3.4**: Scans frontend `package.json` manifests for unpinned `*`/`latest` specifiers and legacy EOL payment-adjacent packages (`moment`, `request`, `jquery < 3.5.0`, `lodash < 4.17.21`, `crypto-js < 4.2.0`, `handlebars < 4.7.7`, `angular 1.x`).

- ⚡ **Audit Payment Scripts & CSP in 60s (Free Zero-Upload Browser Sandbox)**: [PCI DSS v4.0.1 Script Auditor (`tryouraitools.com`)](https://tryouraitools.com/tools/pci-dss-script-auditor/) · [Compliance Hub (`/kit/`)](https://tryouraitools.com/kit/)
- 🔑 **Offline QSA Evidence & Pro Suite (One-Time Commercial License)**: [**Buy `PC1` Pro (`$89` Creem)**](https://www.creem.io/product/prod_2Oaib9RkwYpwhOUO06TVJt) · [**PCI DSS QSA Script Inventory Kit (`$89` Gumroad)**](https://9062378722276.gumroad.com/l/2027-pci-dss-script-inventory-qsa-audit-kit) · [**Buy `BP1` All-Access Suite (`$149` Creem)**](https://www.creem.io/product/prod_4IW32tBICwiOF5P6j1QdEG) · [Enterprise Agentic Ops & MCP Security Kit (`$99` Gumroad)](https://9062378722276.gumroad.com/l/enterprise-agentic-ops-mcp-security-kit)

## Pay-Per-Event Pricing

| Event | Trigger | Default Price |
| :--- | :--- | ---: |
| `actor-start` | Actor run or MCP initialization | `$0.0005` |
| `pci-script-csp-audit` | Script inventory + CSP audit | `$0.005` |
| `pci-eol-dependency-audit` | `package.json` EOL dependency check | `$0.003` |

## Security & Local QSA Evidence

This Actor rejects accidental live API tokens (`sk_live_`, `AKIA`, `ghp_`) and stores zero raw merchant secrets. Need full local offline PDF QSA evidence exports? See <https://tryouraitools.com/kit/>.
