# Porcupine

Porcupine is a small, no-auth, free security visibility scanner for the parts of a public web application that can be inspected safely and cheaply:

- HTTP security headers
- TLS certificate and connection posture
- DNS records
- Email authentication posture
- Technology fingerprinting
- Local CVE matching from detected versions
- JavaScript surface analysis

It is intentionally not the full VulnScope product. Porcupine does not run directory enumeration, API probing, admin portal discovery, cloud bucket probing, authentication analysis, active validation canaries, batch scans, enterprise reports, AI remediation, or any login-gated workflow. Those belong in the full app.

Porcupine exists for a narrower purpose: give anyone a useful first read on a public target without requiring an account and without sending noisy discovery traffic.

## What Porcupine Is

Porcupine is an Express application with a static browser UI and a small scanner backend.

The browser sends a target URL to:

```text
POST /api/scan
```

The backend normalizes the URL, performs the free checks, calculates a simple score, and returns a JSON report. The UI renders that report into sections.

The default port is:

```text
http://localhost:3010
```

You can override it with:

```bash
PORCUPINE_PORT=3010 npm start
```

or:

```bash
PORT=3010 npm start
```

## What Porcupine Is Not

Porcupine is not an exploit scanner.

It does not:

- attempt login
- submit credentials
- brute-force directories
- brute-force subdomains
- upload files
- run SQL injection payloads
- run XSS payloads
- run SSRF payloads
- query cloud metadata endpoints
- mutate records
- bypass authorization
- crawl private authenticated areas
- generate AI findings

This design is deliberate. A free public scanner should be quiet, bounded, and easy to explain.

## Included Modules

### HeaderScanner

The header scanner performs a single landing-page `GET` request, with one retry if the first request fails. It follows redirects and reads the final response headers and body.

It checks for:

- `content-security-policy`
- `strict-transport-security`
- `x-frame-options`
- `x-content-type-options`
- `referrer-policy`
- `permissions-policy`

It also flags obviously weak CSP patterns such as:

- `unsafe-inline`
- `unsafe-eval`
- wildcard sources

The response body is reused by the technology detector and JavaScript analyzer. Porcupine does not fetch linked JavaScript bundles yet; it analyzes the HTML returned by the landing page.

### TLSSScanner

The TLS scanner opens a TLS connection to port `443` for the target hostname.

It records:

- negotiated protocol
- negotiated cipher
- certificate subject
- certificate issuer
- validity window
- certificate fingerprint
- chain authorization status

It flags:

- expired certificates
- certificates expiring in fewer than 30 days
- untrusted certificate chains
- legacy negotiated protocols, if observed

### DNSScanner

The DNS scanner resolves public DNS records:

- `A`
- `AAAA`
- `MX`
- `NS`
- `TXT`
- `CNAME`
- `SOA`
- `CAA`

It does not attempt zone transfer. It does not brute-force subdomains. It does not query certificate transparency logs.

### EmailScanner

The email scanner reads email security posture from DNS.

It checks:

- MX records
- SPF in root TXT records
- DMARC at `_dmarc.<hostname>`
- DKIM using a small common-selector list

The DKIM selectors are:

```text
default
selector1
selector2
google
k1
mail
sendgrid
```

This is intentionally a heuristic. Absence of DKIM in these selectors does not prove DKIM is not used; it means Porcupine did not observe it in the common selectors it checks.

### Tech Detection

The technology detector uses only the landing-page HTML and response headers.

It can identify common technologies such as:

- Apache
- nginx
- Microsoft IIS
- PHP
- WordPress
- Drupal
- Joomla
- Next.js
- React
- Vue.js
- Angular
- jQuery
- Bootstrap

Version extraction is best-effort and depends on visible headers, generator meta tags, or script filenames.

### CVE Matching

CVE matching is local and deterministic.

Porcupine maps detected technologies and visible versions to a small built-in advisory list. A CVE finding is emitted only when Porcupine has a version and that version matches the local rule.

This avoids pretending that unknown versions are vulnerable.

### JavaScript Analysis

The JavaScript analyzer scans the landing-page HTML for:

- potential public secrets
- internal/private URLs
- API-like endpoint strings

It does not execute JavaScript. It does not request linked bundles. It does not call discovered endpoints.

The analyzer masks secret-looking values before returning them to the UI.

## Request Behavior

For one normal scan, Porcupine sends:

```json
{
  "target_http_get": "1 request, 2 only if the first attempt fails",
  "target_tls_handshake": 1,
  "dns_record_lookups": 8,
  "email_dns_lookups": 8,
  "directory_probes": 0,
  "api_probes": 0,
  "auth_probes": 0,
  "cloud_storage_probes": 0,
  "payload_tests": 0
}
```

The exact DNS count is:

- 8 DNSScanner lookups
- 1 DMARC lookup
- 7 DKIM selector lookups

So the `requestProfile.dnsLookups` field is normally `16`.

## Running Locally

From the Porcupine directory:

```bash
npm install
npm start
```

Then open:

```text
http://localhost:3010
```

If you are running this inside the larger workspace and dependencies are already installed in the parent project, Node may resolve packages from the parent `node_modules`. For a standalone clone, run `npm install` in this folder.

## API

### `POST /api/scan`

Request:

```json
{
  "url": "https://example.com"
}
```

Response shape:

```json
{
  "app": "Porcupine",
  "mode": "free-no-auth",
  "target": "https://example.com/",
  "hostname": "example.com",
  "scannedAt": "2026-06-09T00:00:00.000Z",
  "requestProfile": {
    "httpRequestsToTarget": 1,
    "tlsHandshakesToTarget": 1,
    "dnsLookups": 16,
    "activeDiscovery": false,
    "authRequired": false
  },
  "score": 82,
  "grade": "B",
  "findings": [],
  "sections": {
    "headers": {},
    "tls": {},
    "dns": {},
    "email": {},
    "tech": {},
    "cves": {},
    "js": {}
  }
}
```

## Scoring

Porcupine starts each scan at `100`.

Findings subtract points:

```json
{
  "CRITICAL": 20,
  "HIGH": 12,
  "MEDIUM": 6,
  "LOW": 2,
  "INFO": 0
}
```

The score bottoms out at `20`.

Grades are:

```json
{
  "A": "90-100",
  "B": "80-89",
  "C": "60-79",
  "D": "40-59",
  "F": "20-39"
}
```

This score is a simple orientation aid, not a compliance result and not a replacement for a penetration test.

## Full App Access

The footer links to the contact form for users who want to see the full application:

```text
https://tally.so/r/J9oYMK
```

The full app is where login-gated and higher-noise capabilities belong.

## Enterprise Version

Porcupine is the public, free, no-auth surface. The real enterprise version is intentionally broader, deeper, and private.

The enterprise version is designed for authorized security work where the user can prove ownership, define scope, manage teams, and accept the operational responsibility of a more active scanner. It includes capabilities that do not belong in a public unauthenticated tool.

Enterprise capabilities include:

- Advanced attack-surface discovery
- Directory and sensitive-file exposure checks
- Admin, SSO, OAuth, and login-surface detection
- Session and cookie security analysis
- MFA signal analysis
- Cloud exposure detection for AWS, Azure, and GCP assets
- Public bucket and open-storage checks
- DNS infrastructure intelligence
- Dangling record and takeover-risk detection
- API surface mapping
- REST API authentication and rate-limit checks
- GraphQL playground and introspection checks
- Safe active validation canaries for defensive behavior
- Batch and multi-target scans
- Asset inventory
- Scan history
- Compliance mapping for OWASP, CIS, and NIST
- White-label HTML and printable reports
- AI-assisted executive summaries, prioritization, and remediation guidance
- Risk-engine prioritization across assets, findings, and likely attack paths

The enterprise version is kept private for safety and abuse-prevention reasons.

Many enterprise features are still non-exploitative, but they are more active and more sensitive than Porcupine. For example, checking common admin paths, probing API endpoints, testing GraphQL introspection, validating CORS behavior, or detecting open cloud storage can create log entries, reveal operational details, or be misused when run against systems without permission.

Keeping those features private allows the full app to enforce:

- explicit user identity
- authorized-use expectations
- safer defaults
- customer-specific scope boundaries
- auditability
- rate controls
- abuse response
- clearer separation between public education and professional security testing

That boundary is the product philosophy:

```text
Porcupine is public because it is quiet.
Enterprise is private because it is powerful.
```

If you need the enterprise version, use the contact form and describe the environment, ownership, and scanning goals.

## Safety Model

Porcupine's safety model is based on three constraints:

1. Low request volume
2. No exploit payloads
3. No authenticated or bypass behavior

Every module should fit inside those constraints unless the project scope changes explicitly.

If a proposed feature needs directory enumeration, API probing, active validation, authentication testing, cloud exposure probing, or AI remediation, it should not be added to Porcupine by default. It belongs in the full app.
