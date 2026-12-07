# Security & PQC hardening report

> **Agent instructions:** copy this to `security/final-report.md` in the user's project and fill in **every** section. Use rule IDs from `references/00-master-checklist.md`, which are the same IDs as in `security/coverage-matrix.md`. Don't leave placeholders. Write "None" where a section is empty.

| Field | Value |
|---|---|
| Date | |
| Run scope | audit only / audit + fix / greenfield |
| Commit range | `<start-sha>..<end-sha>` (or "uncommitted working tree") |
| Agent / skill version | security-pqc-hardening vX.Y.Z |
| ASVS level / MASVS profile | |
| PQC support last verified | YYYY-MM-DD (sources in Appendix B) |

## 1. Summary

3–6 sentences: what was in scope, overall posture before and after, the most important fixes, the most important open risks, and PQC status in one line.

## 2. Completeness gate (coverage numbers)

- [ ] Re-read `references/00-master-checklist.md` in full on: YYYY-MM-DD
- [ ] Every relevant rule ID is in `security/coverage-matrix.md`
- [ ] No row has an empty, `TODO`, or `IN-PROGRESS` status
- [ ] Every `N/A` cites an intake answer; none is N/A because the rule was "hard"

| Total relevant rules | DONE | ALREADY-OK | N/A | NEEDS-USER-DECISION | BLOCKED |
|---|---|---|---|---|---|
| | | | | | |

Excluded layers (whole prefix not applicable): `<prefix>` — reason.

## 3. Findings by severity

Severity rubric: `references/08-verification-ci.md`.

### Critical
| # | Rule ID | Finding | Location (file:line / endpoint) | Evidence | Status |
|---|---|---|---|---|---|

### High
| # | Rule ID | Finding | Location | Evidence | Status |
|---|---|---|---|---|---|

### Medium
| # | Rule ID | Finding | Location | Evidence | Status |
|---|---|---|---|---|---|

### Low
| # | Rule ID | Finding | Location | Evidence | Status |
|---|---|---|---|---|---|

## 4. What was changed

| Tag | Rule ID(s) | Change | Files / commit | Test or verification evidence |
|---|---|---|---|---|
| [FIXED] | | | | |
| [ADDED] | | | | |

## 5. Needs a user decision

| Rule ID | Question | Options | Recommendation | Impact if deferred |
|---|---|---|---|---|
| [NEEDS-USER-DECISION] | | | | |

## 6. Not possible yet (blocked)

| Rule ID | Tag | Reason | What would unblock it | Recheck date |
|---|---|---|---|---|
| | [NOT-POSSIBLE-YET (reason)] | | | |

## 7. PQC status per layer

| Layer | Key exchange (TLS/SSH/DB) | App-level encryption | Signatures | Status | Evidence (command output / config) |
|---|---|---|---|---|---|
| Web edge / CDN / LB | e.g. X25519MLKEM768 negotiated | — | classical certificates (PQC-PKI-01) | DONE / BLOCKED | `openssl s_client ... -groups X25519MLKEM768` output |
| Mobile (iOS) | | | | | |
| Mobile (Android) | | | | | |
| Backend runtime(s) | | | | | |
| Service-to-service | | | | | |
| Databases | | | | | |
| SSH / admin access | | | | | |
| KMS / HSM | | | | | |
| CI/CD signing | | | | | |

**HNDL exposure remaining:** list the data flows whose confidentiality lifetime exceeds the migration horizon and that are still classical-only, with their recheck dates.

## 8. CBOM summary

Full inventory: `security/cbom.json` (CycloneDX) or `security/cbom.md`.

| Category | Count | Quantum-vulnerable (RSA/ECC) | Hybrid PQ | PQ only | Symmetric/hash (OK) |
|---|---|---|---|---|---|
| TLS endpoints (inbound) | | | | | |
| TLS clients (outbound) | | | | | |
| SSH | | | | | |
| Certificates | | | | | |
| KMS/HSM keys | | | | | |
| Signing keys (code/JWT/webhooks/docs) | | | | | |
| App-level encryption | | | | | |
| Password hashing | | | | | n/a |

Libraries and versions that matter for PQC (OpenSSL, BoringSSL/AWS-LC, Go, JDK, .NET, Node, pyca, Bouncy Castle, CryptoKit): ___

## 9. Compliance mapping (from XC-DATA-03)

| Framework | Requirement | Rule IDs | Status |
|---|---|---|---|

The agent isn't a lawyer. Legal interpretations are marked NEEDS-USER-DECISION.

## 10. Deployment order and rollback (XC-SDLC-06)

| # | Change (rule IDs) | Depends on | Lockout risk? | Rollback |
|---|---|---|---|---|

## 11. Manual actions for the owner

Settings the agent can't apply from the repo (provider consoles, MFA enrollment, credential rotation, registrar locks, app-store settings).

| # | Action | Where | Rule IDs | Done? |
|---|---|---|---|---|

## 12. Residual and accepted risks (XC-SUP-11)

| Risk / advisory | Why it remains | Compensating controls | Owner | Revisit date or trigger |
|---|---|---|---|---|

## 13. Not verified

What the agent could not check (no access, no network, tool missing, production-only behavior) and how the owner can check it. Never guess.

| Item | Rule IDs | Reason not verified | How to verify |
|---|---|---|---|

## 14. Checked and fine

Areas reviewed and found correct, with evidence (so they aren't re-audited without reason).

## 15. Next steps (prioritized)

1. …
2. …
3. …

**Next PQC re-verification date (PQC-MON-02):** YYYY-MM-DD
**Recommended next professional review:** penetration test / audit scope suggestions.

## Appendix A — Tool runs

| Tool | Version | Command | Result | Report location |
|---|---|---|---|---|
| gitleaks | | | | |
| Semgrep / CodeQL | | | | |
| OSV-Scanner / ecosystem SCA | | | | |
| Trivy / Checkov | | | | |
| OWASP ZAP | | | | |
| MobSF | | | | |
| testssl.sh / ssh-audit | | | | |
| PQ negotiation check | | | | |

## Appendix B — Sources checked for PQC claims in this run

| Platform | Claim | Source URL | Date checked |
|---|---|---|---|

---

*This report doesn't replace a professional penetration test or audit. PQC support changes quickly, so re-verify before production rollout. The project owner remains responsible for production changes.*
