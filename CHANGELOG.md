# Changelog

All notable changes to this skill are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/):
- **MAJOR**: workflow or status-vocabulary changes, or rule IDs retired in bulk
- **MINOR**: new rules or layers, new PQC guidance
- **PATCH**: wording fixes, source and date refreshes, version bumps in the PQC tables

## [Unreleased]

## [1.0.0] — 2026-12-07

### Added
- `SKILL.md` with frontmatter for Claude Code and Codex: an 8-phase workflow (intake → set up tracking → audit → plan → step-by-step fix → verify → completeness gate → report), operating rules, change tags, and the reference-file routing table.
- 373 rules with unique IDs across 8 reference files:
  - `01-cross-cutting.md` (52): threat modeling, SSDF, secrets, supply chain (SBOM/SLSA/Sigstore), logging, errors, rate limits, headers, validation, least privilege, crypto baseline, data protection and compliance mapping, incident response, backups.
  - `02-mobile.md` (48): MASVS v2.1 storage, network and pinning, auth and biometrics, platform/IPC, WebView, leakage, resilience, privacy, plus Flutter- and React Native-specific rules.
  - `03-web-frontend.md` (45): XSS and Trusted Types, strict CSP, CSRF, clickjacking, CORS, SRI, cookies, token storage, DOM issues, third-party scripts, redirects, headers, Next.js/SSR, build hygiene.
  - `04-backend-api.md` (68): authentication (Argon2id, MFA, passkeys), sessions, authorization (BOLA/BFLA/BOPLA, tenancy), JWT, injection, SSRF, deserialization, uploads, mass assignment, business logic, GraphQL, WebSockets, webhooks, idempotency, inventory, framework config, app-level crypto.
  - `05-servers-infra.md` (61): CIS OS hardening, SSH (with PQ KEX), firewall, TLS, reverse proxies, containers, Kubernetes, cloud IAM, WAF/DDoS, patching.
  - `06-databases.md` (36): isolation, TLS, encryption at rest and field-level, privileges, RLS (Postgres/Supabase), Firebase rules, Redis, MongoDB, MySQL, backups, audit, retention.
  - `07-pqc.md` (48): threat model (HNDL vs. forgery), standards status (FIPS 203/204/205, FIPS 206 draft, HQC, NIST IR 8547, CNSA 2.0), principles, a 9-step migration playbook, per-layer guidance, config and code snippets with minimum versions, verification methods, sources.
  - `08-verification-ci.md` (15): tool matrix, SAST/SCA/secrets/DAST/mobile/containers/IaC/TLS/SBOM/signing, required checks, security tests, definition of done, coverage gate, severity rubric.
- `00-master-checklist.md` generated 1:1 from the layer files (self-audit passed in both directions).
- Templates: intake questionnaire (groups A–D), coverage matrix (all 373 IDs), final report.
- `examples/github-actions-security.yml`: gitleaks, Semgrep, CodeQL, OSV-Scanner + ecosystem audits, Trivy, Checkov, mobsfscan, Syft SBOM, ZAP baseline (staging), testssl.sh + hybrid PQ TLS check, ssh-audit + PQ KEX check.
- README, AGENTS.md (Codex pointer), LICENSE (MIT), SECURITY.md, CONTRIBUTING.md.

### Verified
- PQC platform support verified from official sources on 2026-12-07 (see `references/07-pqc.md` §8).
