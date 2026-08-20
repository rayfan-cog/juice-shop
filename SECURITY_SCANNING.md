# Security Scanning Profile

OWASP Juice Shop is **intentionally insecure**. Every scanner in this repository is therefore
configured as **report-only**: findings are published to the GitHub Security tab and/or as build
artifacts, but no scan gates a build. The value of the profile is not "is it vulnerable?" (it is,
by design) but *drift detection*: telling apart the ~116 catalogued challenges in
[`data/static/challenges.yml`](data/static/challenges.yml) from vulnerabilities nobody intended to
add.

> Do not "fix" a finding before triaging it. Removing an intentional vulnerability breaks a
> challenge and its E2E test. See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## 1. Scanning profile at a glance

| Layer | Tool | Workflow | Trigger | Output |
| --- | --- | --- | --- | --- |
| SAST | CodeQL (`security-extended`) | [`codeql-analysis.yml`](.github/workflows/codeql-analysis.yml) | push, PR, weekly | SARIF → Security tab (`codeql-*`) |
| SAST (GitLab mirror) | GitLab Auto-DevOps SAST | [`.gitlab-ci.yml`](.gitlab-ci.yml) | GitLab pipelines | GitLab SAST report |
| SCA | `npm run sbom` (CycloneDX) + `npm audit` + Trivy SBOM scan | `sca` job in [`ci.yml`](.github/workflows/ci.yml) | push, PR | SARIF → Security tab (`trivy-sbom`), `bom.json` + audit JSON artifacts, job summary |
| Secrets | gitleaks (full history) + TruffleHog (verified only) | [`secret-scan.yml`](.github/workflows/secret-scan.yml) | push, PR, weekly | SARIF → Security tab (`gitleaks`), JSON artifacts |
| IaC | Trivy `config` + Checkov | [`iac-scan.yml`](.github/workflows/iac-scan.yml) | push/PR touching IaC, weekly | SARIF → Security tab (`trivy-config`, `checkov-*`) |
| Container | Trivy image scan of the locally built image | `container-image` job in [`iac-scan.yml`](.github/workflows/iac-scan.yml) | weekly, manual | SARIF → Security tab (`trivy-image`) |
| DAST (passive) | ZAP baseline against `https://preview.owasp-juice.shop` | [`zap_scan.yml`](.github/workflows/zap_scan.yml) | weekly | ZAP report |
| DAST (active) | ZAP full scan + ZAP API scan of `swagger.yml`, both authenticated, against an ephemeral local instance | [`zap_active_scan.yml`](.github/workflows/zap_active_scan.yml) | weekly, manual | HTML/MD/JSON + SARIF artifacts, job summary |

Alert tuning lives in:

* [`.zap/rules.tsv`](.zap/rules.tsv) – shared ZAP tuning (used by the passive baseline).
* [`.zap/rules-active.tsv`](.zap/rules-active.tsv) – active-scan deltas; the active workflow
  concatenates both files into the rules file it passes to ZAP, so a rule only ever has to be
  written once.
* [`.gitleaks.toml`](.gitleaks.toml) – allowlist for the intentionally committed key material.
* the `query-filters` / `paths-ignore` block in the CodeQL workflow.

### Why `js/missing-rate-limiting` is excluded from CodeQL

Only `/rest/user/reset-password` and the `/rest/2fa/*` routes are wrapped in `express-rate-limit`
in [`server.ts`](server.ts), and the reset-password limiter is *deliberately* bypassable through a
spoofed `X-Forwarded-For` header (`resetPasswordMortyChallenge`). The brute-force, anti-automation
and coupon-guessing challenges all require unthrottled endpoints, so the query fires on virtually
every route in [`routes/`](routes/) and buries the alerts that matter. Missing rate limiting is
tracked as an intentional design property under A04/A07 below instead of as a per-route alert.

### Authenticated DAST

`zap_active_scan.yml` logs in as `admin@juice-sh.op` against the ephemeral instance, masks the
returned JWT in the run log, asserts that it is honoured by the admin-only `/api/Users` (which
answers `401` anonymously — note `/rest/user/whoami` is unsuitable as a check because it reads only
the `token` cookie and answers `200 {"user":{}}` for anonymous callers), and injects it into every
ZAP request through two `replacer` rules (`Authorization: Bearer …` and the `token` cookie the
Angular frontend reads). Without this, the access-control endpoints (`/rest/basket/:id`,
`/api/Users`, `/rest/user/data-export`, the B2B API under `/b2b/v2`) answer `401` and A01 coverage
collapses to nothing. The API scan additionally imports [`swagger.yml`](swagger.yml) with
`-f openapi -O http://localhost:3000`, which gives ZAP the request bodies it cannot guess by
spidering an Angular SPA.

The workflow polls `GET /rest/admin/application-version` for up to five minutes before scanning and
dumps `juice-shop.log` if the instance never comes up, so a failed start is never reported as a
clean scan.

## 2. OWASP Top 10 (2021) coverage

| Category | Primary coverage | Secondary coverage | Representative intentional challenges |
| --- | --- | --- | --- |
| **A01 Broken Access Control** | ZAP full scan **authenticated** (`zap_active_scan.yml`) – forced browsing of `/api/*`, `/rest/*`, basket/order IDs | CodeQL (missing `security.isAuthorized()` on routes), manual review of `routes/` | `basketAccessChallenge`, `adminSectionChallenge`, `csrfChallenge`, `basketManipulateChallenge` (category `Broken Access Control`) |
| **A02 Cryptographic Failures** | CodeQL `security-extended` (`js/weak-cryptographic-algorithm`, `js/insufficient-password-hash`) | gitleaks/TruffleHog for exposed key material; ZAP passive (transport headers) | `forgedCouponChallenge`, `weirdCryptoChallenge`, `continueCodeChallenge`, `premiumPaywallChallenge` (category `Cryptographic Issues`) |
| **A03 Injection** | CodeQL (`js/sql-injection`, `js/code-injection`, `js/xss*`, `js/path-injection`) | ZAP active scan (SQLi, XSS, command injection, path traversal active rules) + ZAP API scan for the B2B endpoints | `unionSqlInjectionChallenge`, `loginAdminChallenge`, `restfulXssChallenge`, `localXssChallenge`, `xxeFileDisclosureChallenge` (categories `Injection`, `XSS`, `XXE`) |
| **A04 Insecure Design** | Manual review against `data/static/challenges.yml`; no scanner detects this reliably | ZAP active scan (business-logic side effects such as negative quantities), CodeQL for missing validation | `negativeOrderChallenge`, `emptyUserRegistration`, `uploadSizeChallenge`, `captchaBypassChallenge`, `resetPasswordMortyChallenge` — plus missing rate limiting on all other routes (categories `Improper Input Validation`, `Broken Anti Automation`) |
| **A05 Security Misconfiguration** | Trivy `config` + Checkov on `Dockerfile`, `terraform/`, `infrastructure/` | ZAP passive rules (security headers, verbose errors, exposed metadata files) | `errorHandlingChallenge`, `deprecatedInterfaceChallenge`, `loginSupportChallenge`, `misplacedIacFiles` / `iacLeakedKeyChallenge` (category `Security Misconfiguration`) |
| **A06 Vulnerable & Outdated Components** | `sca` job: CycloneDX SBOM (`bom.json`) + `npm audit` + Trivy SBOM scan; Trivy image scan for OS packages | Dependabot config in [`.dependabot/`](.dependabot) | `knownVulnerableComponentChallenge`, `typosquattingNpmChallenge`, `supplyChainAttackChallenge`, `vulnerableDockerImageChallenge` (category `Vulnerable Components`) |
| **A07 Identification & Authentication Failures** | ZAP full scan authenticated + CodeQL (JWT verification, hardcoded keys in `lib/insecurity.ts`) | gitleaks (leaked JWT signing material), manual review of `routes/login.ts`, `routes/2fa.ts` | `loginAdminChallenge`, `twoFactorAuthUnsafeSecretStorageChallenge`, `oauthUserPasswordChallenge`, `resetPasswordBenderChallenge` (category `Broken Authentication`) |
| **A08 Software & Data Integrity Failures** | `sca` job (SBOM as the integrity baseline) + Trivy image scan (`--scanners vuln,secret`) | CodeQL (`js/unsafe-deserialization`), Checkov/Trivy for unpinned base images | `yamlBombChallenge`, `rceChallenge`, `rceOccupyChallenge` (category `Insecure Deserialization`) |
| **A09 Security Logging & Monitoring Failures** | Manual review – logging behaviour is challenge material, not a scanner target | ZAP passive (`Information Disclosure` alerts on the exposed log endpoint) | `accessLogDisclosureChallenge`, `exposedMetricsChallenge`, `dlpPasswordSprayingChallenge`, `misplacedSignatureFileChallenge` (category `Observability Failures`) |
| **A10 SSRF** | ZAP active scan of `/profile/image/url` and the redirect endpoints | CodeQL (`js/request-forgery`, `js/server-side-unvalidated-url-redirection`) | `ssrfChallenge`, `redirectCryptoCurrencyChallenge`, `redirectChallenge` (categories `Unvalidated Redirects`, `Miscellaneous`) |

Coverage gaps worth knowing about:

* A04 and A09 have **no automated detector**. Changes in these areas need human review; the tables
  above only tell you which challenges are supposed to exist.
* The ZAP `OUTOFSCOPE` entries in `.zap/rules-active.tsv` (file upload/`memories`, `data-export`,
  chatbot, data erasure) trade a small amount of A01/A03 coverage for scan stability; those routes
  are covered by the API tests in [`test/api/`](test/api) instead.
* DAST results are archived as artifacts rather than pushed to the Security tab: ZAP findings are
  URLs, not source locations, so they cannot be rendered as code scanning alerts. The SARIF written
  by [`scripts/zapToSarif.mjs`](scripts/zapToSarif.mjs) exists for downstream vulnerability
  management (DefectDojo and similar).

## 3. Triaging a finding

Work through these steps before opening an issue or changing code.

1. **Is the file intentionally insecure?**
   `data/static/codefixes/**`, `terraform/**`, `infrastructure/**`, `encryptionkeys/**`, `ctf.key`
   and `frontend/src/assets/private/**` are challenge material by definition
   (see the "Insecure Infrastructure Code" note in [AGENTS.md](AGENTS.md)).
2. **Is there a challenge for it?** Search the catalogue for the affected route, sink or key:
   ```bash
   grep -n -i "reset-password" data/static/challenges.yml
   grep -n "vuln-code-snippet" routes/login.ts   # marks intentional vulnerable lines
   ```
   Code that is part of a coding challenge is fenced with `vuln-code-snippet` comments; a finding on
   such a line is intentional. Same for the mapping in the previous section: a ZAP SQL injection
   alert on `/rest/products/search` maps to `unionSqlInjectionChallenge`.
3. **Does the alert have a matching E2E/API test?** `grep -rn "<challengeKey>" test/ cypress/`.
   A green test proves the vulnerability is required to stay.
4. **Otherwise treat it as unexpected** and file an issue with the SARIF/report excerpt, the tool
   and rule ID, and the commit that introduced it (`git log -S` on the affected line).
   Unexpected findings are typically:
   * a *new* vulnerable dependency that no challenge references (compare against the
     `Vulnerable Components` challenge list),
   * a real credential committed by accident (the gitleaks allowlist deliberately does not cover
     `.env*`, CI configuration or cloud provider tokens),
   * a vulnerability in code that is *not* fenced with `vuln-code-snippet`, e.g. in
     `lib/`, `models/` or the Angular frontend,
   * an IaC misconfiguration outside `terraform/` and `infrastructure/`, e.g. in `Dockerfile` or
     `docker-compose*.yml`.
5. **Suppress instead of fixing** when the finding is intentional and recurring: add a tuning entry
   (with a comment naming the challenge) to `.zap/rules-active.tsv`, `.gitleaks.toml` or the CodeQL
   `query-filters` block, so the next run stays readable.

### Known baseline (expected, do not file)

* gitleaks reports ~14 hits after allowlisting, dominated by historic commits
  (`routes/login.js`, `server.js`, `data/datacreator.js`, `.travis.yml`) and by
  `terraform/networking.tf`, which is the target of `iacLeakedKeyChallenge` – the leaked key is the
  point of that challenge, so it stays unfiltered as a positive control that the scanner works.
* Trivy `config` and Checkov report dozens of AWS findings in `terraform/` and
  `infrastructure/terraform/` (open security groups, unencrypted volumes, plaintext
  `private_key`, HTTP listener). All are intentional; `data/static/codefixes` is skipped so the
  "Fix It" variants do not duplicate them.
* Checkov flags `CKV_DOCKER_2` (no `HEALTHCHECK`) and `CKV_DOCKER_7` (unpinned distroless base
  image) on the `Dockerfile`.
* `npm audit` reports advisories against pinned old versions of e.g. `lodash`, `sanitize-html`,
  `jsonwebtoken` and `express-jwt`; these back the `Vulnerable Components` challenges.

## 4. Running the scans locally

```bash
# SCA
npm install -g @cyclonedx/cyclonedx-npm && npm run sbom
npm audit --json > npm-audit.json; node scripts/summarizeNpmAudit.mjs npm-audit.json
docker run --rm -v "$PWD:/work" -w /work aquasec/trivy:0.74.0 sbom bom.json --scanners vuln

# Secrets
docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.28.0 \
  detect --source /repo --config /repo/.gitleaks.toml --redact --exit-code 0

# IaC & container
docker run --rm -v "$PWD:/work" -w /work aquasec/trivy:0.74.0 \
  config . --skip-dirs node_modules,frontend/node_modules,vagrant,data/static/codefixes
pip install checkov && checkov --directory terraform --framework terraform --soft-fail

# DAST (needs a running instance: npm start)
mkdir -p zap-wrk && cat .zap/rules.tsv .zap/rules-active.tsv > zap-wrk/rules.tsv
cp swagger.yml zap-wrk/ && chmod -R a+rwX zap-wrk
TOKEN=$(curl -s -H 'Content-Type: application/json' \
  -d '{"email":"admin@juice-sh.op","password":"admin123"}' \
  http://localhost:3000/rest/user/login | jq -r '.authentication.token')
docker run --rm --network host -v "$PWD/zap-wrk:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://localhost:3000 \
  -c rules.tsv -J zap-full-report.json -I \
  -z "-config replacer.full_list(0).description=jwt \
      -config replacer.full_list(0).enabled=true \
      -config replacer.full_list(0).matchtype=REQ_HEADER \
      -config replacer.full_list(0).matchstr=Authorization \
      -config replacer.full_list(0).regex=false \
      -config replacer.full_list(0).replacement='Bearer $TOKEN'"
node scripts/zapToSarif.mjs zap-wrk/zap-full-report.json zap-wrk/zap-full-report.sarif zap-full
```

CodeQL can be reproduced with the [CodeQL CLI](https://docs.github.com/en/code-security/codeql-cli)
using the same `security-extended` pack and the query filter from the workflow.
