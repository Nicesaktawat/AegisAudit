# AegisAudit

Autonomous security compliance posture scoring, remediation tracking, and executive reporting for Jira and Confluence — built on **Atlassian Forge** for **Codegeist 2026**.

## Overview

AegisAudit turns security issues in Jira into auditable compliance workflows instead of black-box AI summaries. It combines deterministic risk posture scoring, Teamwork Graph-backed reviewer resolution, Confluence executive reporting, a Stateless MCP server, and Rovo Agent configuration inside a single Forge app.

## Key Capabilities

- **Deterministic Compliance Posture Scoring** — Computes transparent, reproducible scores from CVSS base score, domain risk adjustment (case-insensitive normalization such as `FinTech` / `fintech` / `FINTECH`), and sub-task remediation progress.
  - Example: CVSS `7.5` (`Base: 40`) + `Domain: FinTech (-5)` + `Sub-task Progress (4/4 Done): +53` = **`88` (`MITIGATED`)**.
- **Baseline Framework Mapping (`PCI-DSS 4.0` & `SOC 2 Type II`)** — Maps findings to domain baseline controls with context-aware `CC7.2 Anomaly detection` gap text referencing the component, threat ID, and terms (token-replay wording is used only when terms include `token`, `oauth`, or `replay`).
- **Jira UI Kit Dashboard (`AegisAudit Posture`)** — Project page displaying posture KPIs and resolving a human `Security reviewer` while filtering out app/bot accounts (`accountType === "app"`, `aegis-audit`, `AegisAudit`).
- **Confluence Executive Reporting** — Publishes the **Executive Compliance Posture Report** showing **Average posture score** separately from the open/not-mitigated count.
- **Stateless MCP Server (`mcpWebtrigger`)** — Exposes JSON-RPC MCP tools (`calculate_posture_score`, `evaluate_compliance_controls`) for external AI agents and IDEs.
- **Rovo Agent Configuration** — Declares `@Aegis Auditor` and the `audit-project-compliance` action (`actionVerb: CREATE`) in `manifest.yml`.
  - *Transparency note:* Our development site (`aegis-dev-2026.atlassian.net`) did not surface the Rovo Chat UI. The exact same Forge action handlers power Jira, Confluence, and the Stateless MCP server directly, and the Rovo agent module is configured and lint-verified for sites with Rovo enabled.

## Deployed Versions

| Environment | Version | Site | Apps | Runtime |
| :--- | :--- | :--- | :--- | :--- |
| Production | `2.2.0` | `aegis-dev-2026.atlassian.net` | Jira, Confluence | `nodejs22.x` |
| Development | `4.6.0` | `aegis-dev-2026.atlassian.net` | Jira, Confluence | `nodejs22.x` |

Last production deployment: `Dec 22, 2026 10:21:13 UTC`.

## Forge Functions (`manifest.yml`)

- `analyzeComplianceRisk` (`index.analyzeComplianceRisk`)
- `createSubtasks` (`index.createRemediationSubtasks`)
- `publishReport` (`index.publishAuditReport`)
- `auditProjectCompliance` (`index.auditProjectComplianceAction`, `actionVerb: CREATE`)
- `resolver` (`index.handler`)
- `autoTriage` (`index.autoTriage`)
- `mcpWebtrigger` (`index.mcpWebtrigger`)
- `postureResolver` (`index.postureHandler`)

## Testing the Stateless MCP Endpoint

```bash
# 1. Deterministic posture score (case-insensitive domain normalization)
curl -sS -X POST "[https://5f9c77ad-d797-49fd-813e-fa7ddb8d1bcd.hello.atlassian-dev.net/x1/N_KBGw6hzcIdhtMJ0EyicjV7Ofg](https://5f9c77ad-d797-49fd-813e-fa7ddb8d1bcd.hello.atlassian-dev.net/x1/N_KBGw6hzcIdhtMJ0EyicjV7Ofg)" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"calculate_posture_score","arguments":{"cvssScore":7.5,"domain":"FinTech","subtaskStatuses":["done","done","done","done"]}}}'

# 2. Compliance control evaluation (dynamic CC7.2 gap wording)
curl -sS -X POST "[https://5f9c77ad-d797-49fd-813e-fa7ddb8d1bcd.hello.atlassian-dev.net/x1/N_KBGw6hzcIdhtMJ0EyicjV7Ofg](https://5f9c77ad-d797-49fd-813e-fa7ddb8d1bcd.hello.atlassian-dev.net/x1/N_KBGw6hzcIdhtMJ0EyicjV7Ofg)" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"evaluate_compliance_controls","arguments":{"domain":"FinTech","severity":"CRITICAL","cveId":"CVE-2023-34362","terms":["sql","injection"]}}}'
```

## Installation

Install AegisAudit onto **Jira** and **Confluence** using the Forge Distribution link provided on the Codegeist 2026 Devpost submission page (configured for **Sharing with anyone**).

## Security, Privacy & Legal

- Processing runs inside the Atlassian Forge runtime without storing personal user data outside Atlassian Cloud.
- Public vulnerability identifiers (e.g., CVE IDs) and technical keywords may be queried against the public NVD API for metadata enrichment.
- See [Privacy Policy](./PRIVACY.md) and [Terms of Service](./TERMS.md).

*Disclaimer: Compliance mappings, posture scores, and generated reports are informational tools and do not constitute formal legal advice or accredited audit certification.*
