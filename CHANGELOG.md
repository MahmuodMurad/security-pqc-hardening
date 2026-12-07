# Changelog

All notable changes to this skill are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/):
- **MAJOR**: workflow or status-vocabulary changes, or rule IDs retired in bulk
- **MINOR**: new rules or layers, new PQC guidance
- **PATCH**: wording fixes, source and date refreshes, version bumps in the PQC tables

## [Unreleased]

## [1.1.0] — 2026-12-07

### Added
- 54 rules (373 → 427), all in the existing ID format and structure:
  - Cross-cutting: `XC-ARCH-01` (defense in depth, no layer trusts another), `XC-SDLC-05..07` (config as code for every layer; deployment order, rollback, and lockout-safe changes; single-concern commits and deploy approval), `XC-SUP-10..11` (unused dependencies; risk acceptance for unfixable advisories), `XC-ACCT-01..02` (MFA on every provider account; scoped provider API tokens), `XC-DATA-04` (data-subject rights and consent).
  - Mobile: `MOB-LEAK-05` (crash and telemetry scrubbing), `MOB-PUSH-01` (push notifications on the client), `MOB-RN-06` (native hardening through config plugins with generated native folders).
  - Frontend: `FE-AUTH-04` (UI gating is not authorization), `FE-BUILD-04..07` (SPA cache headers, safe SPA fallback and document root, client env-var inventory for all bundlers, no dev tooling in production).
  - Backend: `API-AUTHN-11..12` (TOTP replay protection; account recovery), `API-OTP-01..02` (one-time codes; SMS pumping and send-budget limits), `API-ADMIN-01..02` (staff plane separation and review), `API-FILE-06..07` (presigned uploads and downloads), `API-LOGIC-04` (unauthenticated endpoints that store data), `API-PAY-01..02` (server-side payment and purchase verification; card data out of scope), `API-PUSH-01` (push notifications on the server), `API-CFG-06` (metrics, health, and API docs not public), `API-LLM-01..06` (OWASP Top 10 for LLM Applications 2025).
  - Servers: `SRV-DNS-01..05` (registrar lock, DNSSEC, dangling records, SPF/DKIM/DMARC/MTA-STS, origin-IP secrecy), `SRV-FW-04..06` (subnet tiers and network ACLs, default security groups, persistent IPv6-aware host firewall), `SRV-PROXY-07..09` (loopback-only app, catch-all default server, method allow-list), `SRV-BAN-01..02` (automated IP banning; real client IP), `SRV-CTR-09` (container runtimes bypassing the host firewall), `SRV-CLOUD-09` (object storage), `SRV-CDN-01` (no caching of private responses, web cache deception).
  - Databases: `DB-RET-04` (remove test data and accounts before launch).
  - Verification: `VER-EXT-01` (external exposure checks).
- Intake questions for OTP, push, AI/LLM, admin plane, unauthenticated data-storing endpoints, presigned uploads, custom domain and email, CDN, object storage, shell access, and provider accounts.
- Final-report sections: deployment order and rollback, manual actions for the owner, residual and accepted risks, not verified, checked and fine.
- CI example job `exposure`: sensitive and scanner paths, docs and metrics, unknown Host, security headers, TRACE, direct origin access, open ports, and DNS checks (CAA, DNSSEC, SPF, DMARC).

### Changed
- Clarified existing rules (IDs unchanged): `XC-SEC-06` (secrets pasted into chats or AI sessions count as leaked), `XC-RATE-01` (per-account keys for authenticated traffic), `MOB-NET-02` (explicit `usesCleartextTraffic="false"`), `MOB-PLAT-01` (no tokens in deep links), `MOB-PRIV-01` (merged-manifest and library permissions), `MOB-RES-03` (release smoke test after shrinking), `MOB-RES-05` (never ship debug-signed builds), `FE-HDR-01` (automated header test), `FE-CSP-04` (E2E against the production build), `FE-BUILD-01` (more bundlers, proxy `.map` 404), `API-SESS-05` (hashed refresh tokens, family lifetime), `API-CFG-03` (hop count must match the real proxy count), `API-INV-02` (URL-API construction, redirects, response cap), `SRV-OS-05` (SYN cookies, ICMP limits), `SRV-PROXY-06` (scanner paths and `.map`), `SRV-WAF-02` (secret header or mTLS when IPs can't be restricted).
- `SKILL.md`: lockout-safe step guidance, relevance shortcuts for the new areas, and the new report sections.
- `MOB-LEAK-03`, `MOB-PLAT-05`, `FE-DOM-03`: concrete grep-based verify steps instead of "code review".

### Fixed
- HSTS `preload` is no longer in the default header value: `FE-HDR-01` and `SRV-TLS-03` now add it only when the preload readiness conditions are met (the two rules were inconsistent).
- PQC: hybrid ECDHE-MLKEM for TLS is now cited as RFC 10024 (it was a draft); Go `crypto/mldsa` confirmed in Go 1.27; Windows Schannel, Azure Front Door, Azure App Service, and Android platform TLS status updated from "unverified" with sources dated 2026-12-07 (`PQC-TLS-01`, `PQC-TLS-04`, `PQC-HYB-01`, `PQC-SRV-02`, `PQC-MOB-02`, `PQC-BE-03`, `PQC-BE-05`); testssl.sh command corrected (`VER-TLS-01`).
- README Codex badge now points to the current Codex skills docs.

### Deprecated
- Nothing.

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
