# Porcupine Architecture

This document explains Porcupine as a system: how a scan moves through the application, which modules exist, what each module is allowed to do, what data is preserved, and how to reason about future changes.

Porcupine is intentionally small. The point is not to compete with the full scanner. The point is to provide a clean, comprehensible, no-auth security snapshot with a strict request budget.

## Design Philosophy

Porcupine follows four architectural rules.

### 1. The free scanner must be explainable

A user should be able to ask, "What did this send to my site?" and get a short answer:

```text
One landing-page GET, one TLS handshake, and public DNS lookups.
```

There is no hidden crawling, no directory wordlist, no login behavior, and no payload fuzzing.

### 2. Modules should be isolated

Each scanner module lives in `scanners/` and exports one main function.

The server orchestrates modules, but it does not contain their detailed detection logic.

### 3. The server owns orchestration

The browser is a renderer and input surface. It does not perform security logic. It calls `/api/scan`, receives structured JSON, and renders sections.

### 4. Findings must be evidence-backed

A finding should include:

- a stable ID
- a title
- severity
- category
- evidence
- recommendation

This common shape is produced by `scanners/finding.js`.

## File Layout

```text
Porcupine/
  index.html
  styles.css
  app.js
  server.js
  package.json
  scanners/
    finding.js
    headerScanner.js
    tlsScanner.js
    dnsScanner.js
    emailScanner.js
    techDetector.js
    cveMatcher.js
    jsAnalyzer.js
```

### `index.html`

The page shell.

It contains:

- top navigation
- scan input
- list of free modules
- results container
- footer CTA linking to the Tally form

It does not contain business logic.

### `styles.css`

The visual system.

It defines:

- dark Porcupine theme
- responsive layout
- scan module tiles
- result cards
- finding cards
- footer CTA

### `app.js`

The browser controller.

Responsibilities:

- read the target URL input
- call `POST /api/scan`
- handle loading and error states
- render returned sections
- escape output before injecting it into the DOM

It does not perform scanning. This is important because browser-based scanning would run into CORS limitations and would also make request behavior harder to audit.

### `server.js`

The application server and scan orchestrator.

Responsibilities:

- serve static frontend files
- normalize target URLs
- run scanner modules
- aggregate findings
- calculate score and grade
- return the report JSON

### `scanners/finding.js`

Tiny helper for a consistent finding shape.

```js
{
  id,
  title,
  severity,
  category,
  evidence,
  recommendation
}
```

### `scanners/headerScanner.js`

Performs the only HTTP request to the target application.

It uses:

```js
fetch(target, {
  method: 'GET',
  redirect: 'follow',
  signal: AbortSignal.timeout(7000)
})
```

It retries once if the first request fails.

Outputs:

- reachability
- HTTP status
- response headers
- response body
- header findings

The response body is intentionally kept in the module output because downstream modules use it for technology detection and JavaScript analysis.

### `scanners/tlsScanner.js`

Opens a TLS socket to:

```text
<hostname>:443
```

It does not send an HTTP request over this socket. It inspects the handshake.

Outputs:

- protocol
- cipher
- authorization status
- authorization error
- certificate subject
- certificate issuer
- validity dates
- fingerprint
- TLS findings

### `scanners/dnsScanner.js`

Uses Node's `dns.promises.resolve()`.

Record types:

```text
A
AAAA
MX
NS
TXT
CNAME
SOA
CAA
```

Outputs:

- record map
- lookup count
- DNS findings

It does not:

- attempt AXFR
- brute-force subdomains
- query certificate transparency logs
- call external DNS-over-HTTPS providers

### `scanners/emailScanner.js`

Builds on DNS data and performs additional mail-authentication lookups.

It checks:

- MX from the DNS result
- SPF in root TXT records
- DMARC via `_dmarc.<hostname>`
- DKIM via common selectors

DKIM selectors:

```text
default
selector1
selector2
google
k1
mail
sendgrid
```

Because DKIM selectors are arbitrary, this module reports "not detected" rather than claiming "absent" in a mathematically complete sense.

### `scanners/techDetector.js`

Analyzes only:

- landing-page HTML
- response headers

It detects technology hints from:

- `Server` header
- `X-Powered-By` header
- generator meta tag
- known HTML markers
- known script filename patterns

It does not download JavaScript bundles or assets.

### `scanners/cveMatcher.js`

Matches detected technologies against a small local CVE table.

A finding is emitted only when:

1. a technology is detected,
2. a version is visible, and
3. the version matches a local rule.

If a technology is detected with an unknown version, the module may include possible CVE records in `matches`, but it does not emit a vulnerability finding.

This distinction reduces false positives.

### `scanners/jsAnalyzer.js`

Scans the landing-page HTML text for:

- secret-like strings
- private/internal URLs
- API-like endpoint strings

It masks secret-looking values and returns a bounded list.

It does not:

- execute JavaScript
- request discovered endpoints
- download linked bundles
- test discovered endpoints

## Scan Lifecycle

The scan begins in the browser and ends as a structured JSON report.

```text
User enters URL
  -> app.js calls POST /api/scan
  -> server.js normalizes URL
  -> server.js extracts hostname
  -> HeaderScanner, TLSSScanner, DNSScanner run in parallel
  -> EmailScanner consumes DNSScanner output
  -> Tech Detection consumes HeaderScanner output
  -> CVE Matching consumes Tech Detection output
  -> JS Analysis consumes HeaderScanner output
  -> server.js aggregates findings
  -> server.js calculates score and grade
  -> app.js renders sections and findings
```

## Dependency Graph

```text
Target URL
  |
  v
normalizeTarget()
  |
  +--> HeaderScanner --------+
  |                          |
  |                          +--> Tech Detection --> CVE Matching
  |                          |
  |                          +--> JS Analysis
  |
  +--> TLSSScanner
  |
  +--> DNSScanner -----------> EmailScanner
  |
  v
summarizeFindings()
  |
  v
JSON report
  |
  v
Browser renderer
```

## Sequential vs Parallel Work

The first three scanner modules run in parallel:

```js
const [headers, tls, dns] = await Promise.all([
  scanHttpHeaders(target),
  scanTls(hostname),
  scanDns(hostname)
]);
```

Then dependent modules run:

```text
EmailScanner after DNSScanner
Tech Detection after HeaderScanner
CVE Matching after Tech Detection
JS Analysis after HeaderScanner
```

This is a small fan-out/fan-in architecture. It avoids deep orchestration complexity while still reducing scan duration.

## Request Model

### Requests to the target web application

HeaderScanner:

```text
GET /
```

More precisely, it sends a `GET` to the normalized input URL.

Maximum:

```text
2 GET requests
```

The second request happens only if the first request fails.

TLSSScanner:

```text
1 TLS handshake to port 443
```

This is not an HTTP request.

DNS and Email scanners:

```text
DNS lookups only
```

### Requests not sent

Porcupine does not send:

```text
GET /.git/HEAD
GET /.env
GET /admin
GET /login
POST /graphql
POST /api/*
OPTIONS /*
```

It does not send test payloads.

It does not crawl links.

It does not fetch discovered endpoints.

## Report Shape

The API returns:

```js
{
  app,
  mode,
  target,
  hostname,
  scannedAt,
  requestProfile,
  score,
  grade,
  findings,
  sections
}
```

### `requestProfile`

This field explains scan behavior:

```js
{
  httpRequestsToTarget,
  tlsHandshakesToTarget,
  dnsLookups,
  activeDiscovery,
  authRequired
}
```

For Porcupine:

```js
activeDiscovery: false
authRequired: false
```

Those values are part of the product promise.

### `sections`

The `sections` object contains raw-ish module outputs:

```js
{
  headers,
  tls,
  dns,
  email,
  tech,
  cves,
  js
}
```

Each section may include its own `findings` array.

## Scoring Model

Scoring is intentionally simple.

Start:

```text
100
```

Subtract:

```text
CRITICAL: 20
HIGH:     12
MEDIUM:    6
LOW:       2
INFO:      0
```

Minimum:

```text
20
```

Grades:

```text
A: 90-100
B: 80-89
C: 60-79
D: 40-59
F: 20-39
```

This model is not a risk engine. It is a readable orientation score for a free scanner.

## Security Boundaries

Porcupine's default boundary is:

```text
observe public configuration, do not validate exploitability
```

Allowed:

- HTTP landing-page header collection
- TLS handshake inspection
- public DNS lookup
- DMARC/DKIM/SPF lookup
- local text analysis
- local version-to-CVE matching

Not allowed:

- directory enumeration
- subdomain brute forcing
- active API validation
- GraphQL introspection
- admin/login discovery
- cloud bucket probing
- active canary payloads
- file upload testing
- credential testing
- SSRF testing
- exploitation

## Performance Characteristics

Typical scan duration is dominated by:

1. target HTTP response time
2. TLS handshake time
3. DNS resolver latency
4. DKIM selector lookup latency

Memory usage is low. The largest object is usually the landing-page response body.

Bandwidth usage is low because Porcupine fetches only the submitted page, not every asset referenced by it.

## Extension Points

Good Porcupine extensions:

- more header quality checks
- better TLS certificate interpretation
- richer DNS formatting
- more precise email policy grading
- more framework signatures from the landing HTML
- more local CVE rules
- better UI explanations
- export of the current report JSON

Bad Porcupine extensions:

- directory brute forcing
- admin panel discovery
- API probing
- GraphQL introspection
- active injection canaries
- cloud storage probing
- authentication testing

Those features belong in the full authenticated app, not in Porcupine.

