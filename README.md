# CRA Desk — EU Cyber Resilience Act Consultancy Workbench (Prototype)

100% browser-local prototype for boutique European cybersecurity consultancies managing SME compliance under **Regulation (EU) 2024/2847 (EU Cyber Resilience Act)**.

## Capabilities
- **SBOM & BSI TR-03183-2 Readiness Audit:** Parses CycloneDX (1.4–1.6) and SPDX (2.2–2.3) JSON files locally in the browser, flags missing BSI TR-03183-2 mandatory fields (SHA-256 hashes, supplier, license, PURL/CPE, dependency graph), and supports optional live CVE lookups via `api.osv.dev`.
- **Article 14 ENISA SRP 24-Hour Workbench:** Calculates statutory 24h Early Warning, 72h Notification, and 14-day Final Report deadlines in UTC, generates structured ENISA SRP JSON payloads, computes a tamper-evident SHA-256 digest via Web Crypto API, and formats a printable PDF dossier.
- **Annex III / IV Product Classifier & EU SECURE Grant Calculator:** Maps products to Default, Important Class I/II, or Critical conformity routes and estimates 50% EU SECURE SME co-funding (up to EUR 30,000).
- **10-Year Annex VII Technical File Builder:** Tracks all 8 mandatory technical documentation sections per SME client workspace and exports a SHA-256 sealed JSON bundle.
