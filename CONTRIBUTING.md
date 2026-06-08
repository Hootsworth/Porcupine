# Contributing to Porcupine

Porcupine is small on purpose. Contributions should preserve that smallness.

This guide explains how to work on the project, how to add scanner modules, how to think about safety, and what kinds of changes belong here versus in the full app.

## Project Mission

Porcupine is the free, no-auth scanner.

It should answer:

```text
What can we learn safely from the public landing page, TLS handshake, DNS records, email authentication records, visible technologies, local CVE hints, and landing-page JavaScript text?
```

It should not answer:

```text
How much of the application can we actively discover, validate, or attack?
```

That second question belongs to the full authenticated product.

## Local Setup

Clone the repository, then run:

```bash
npm install
npm start
```

Open:

```text
http://localhost:3010
```

To use a different port:

```bash
PORCUPINE_PORT=3011 npm start
```

## Development Checks

Before opening a pull request, run:

```bash
node --check server.js
```

Then check scanner and frontend scripts:

```bash
for f in scanners/*.js app.js; do node --check "$f" || exit 1; done
```

If you add tests later, document the command here and make it part of the expected contribution workflow.

## Repository Style

Porcupine uses:

- CommonJS modules
- Express
- plain HTML
- plain CSS
- plain browser JavaScript

Do not introduce a frontend framework unless there is a very strong reason. The project is currently understandable by reading a handful of files. That is a feature.

## Code Organization

Scanner modules live in:

```text
scanners/
```

Each scanner should:

1. export one main function,
2. return a structured object,
3. include a `name`,
4. include a `findings` array,
5. avoid side effects,
6. avoid writing files,
7. avoid hidden network requests.

Use `scanners/finding.js` for findings.

Example:

```js
const { finding } = require('./finding');

async function scanSomething(input) {
  return {
    name: 'SomethingScanner',
    findings: [
      finding(
        'SOMETHING-ID',
        'Readable Finding Title',
        'LOW',
        'Something',
        'Evidence goes here',
        'Recommendation goes here'
      )
    ]
  };
}

module.exports = { scanSomething };
```

## Safety Rules

Porcupine has stricter rules than a normal security scanner.

### Allowed

Allowed behavior:

- one landing-page `GET`, with one retry on failure
- one TLS handshake
- public DNS lookups
- SPF, DMARC, and DKIM DNS lookups
- local parsing of returned HTML
- local parsing of returned headers
- local CVE matching from visible technology versions

### Not Allowed

Do not add:

- directory enumeration
- sensitive-file probing
- admin path probing
- login page discovery
- authentication attempts
- credential submission
- password spraying
- credential stuffing
- API endpoint probing
- GraphQL introspection
- SSRF payloads
- SQL injection payloads
- XSS payloads
- XXE payloads
- SSTI payloads
- command injection payloads
- path traversal payloads
- file uploads
- cloud bucket probing
- cloud metadata endpoint references
- recursive crawling
- fetching every linked JavaScript bundle by default

If a proposed feature needs any of those, it belongs in the full app, not Porcupine.

## Request Budget Policy

The current expected budget for a normal scan is:

```json
{
  "target_http_get": "1, or 2 if retry is needed",
  "tls_handshake": 1,
  "dns_lookups": 16,
  "active_discovery": 0,
  "payload_tests": 0
}
```

Any pull request that increases target HTTP requests must explain why.

Any pull request that adds a new class of target request should be treated as a product decision, not a routine code change.

## Adding Header Checks

Header checks usually belong in:

```text
scanners/headerScanner.js
```

Good additions:

- checking for a missing modern browser security header
- parsing a weak directive
- improving evidence text
- improving remediation text

Be careful with severity. A missing header is not automatically critical. Most header issues should be `LOW`, `MEDIUM`, or occasionally `HIGH` when the risk is central, such as missing HSTS or missing CSP.

## Adding TLS Checks

TLS checks belong in:

```text
scanners/tlsScanner.js
```

Good additions:

- certificate SAN parsing
- better issuer display
- key algorithm display
- clearer certificate expiry states
- more protocol/cipher interpretation

Avoid turning this into a complete TLS scanner unless the request model remains simple and transparent.

## Adding DNS Checks

DNS checks belong in:

```text
scanners/dnsScanner.js
```

Good additions:

- richer CAA interpretation
- record normalization
- clearer NS/SOA display
- warnings for contradictory or missing public records

Do not add zone transfer attempts. Do not add subdomain brute forcing.

## Adding Email Security Checks

Email checks belong in:

```text
scanners/emailScanner.js
```

Good additions:

- DMARC policy strength
- SPF `-all`, `~all`, `?all` interpretation
- DMARC aggregate/report URI display
- DKIM record formatting

Be precise with DKIM language. Unless you know every selector, you can say "not detected with checked selectors", not "missing everywhere".

## Adding Technology Detection

Technology detection belongs in:

```text
scanners/techDetector.js
```

Good additions:

- new landing-page HTML markers
- generator meta support
- server header parsing
- script filename version extraction

Do not fetch extra assets by default. If the version is not visible from the landing page or headers, leave it unknown.

## Adding CVE Rules

CVE matching belongs in:

```text
scanners/cveMatcher.js
```

Good CVE rules are:

- locally deterministic
- based on a visible version
- conservative
- easy to explain

Do not emit a vulnerability finding for unknown versions. Unknown version means "possible advisory context", not "confirmed affected".

## Adding JavaScript Analysis

JavaScript analysis belongs in:

```text
scanners/jsAnalyzer.js
```

Good additions:

- more secret regexes with false-positive filters
- better masking
- safer endpoint extraction
- better internal URL detection

Never return full secret values. Mask them.

Do not call discovered endpoints.

## UI Contributions

The UI should remain:

- clear
- dense enough for scanning
- not a marketing landing page
- responsive
- readable on mobile

Avoid adding decorative complexity that competes with scan results.

The footer contact link should remain visible:

```text
https://tally.so/r/J9oYMK
```

That is the bridge to the full app.

## Severity Guidelines

Use this rough scale:

### `CRITICAL`

Reserved for evidence-backed issues that imply immediate serious exposure, such as a precisely matched high-impact CVE on an exact affected version.

### `HIGH`

Used for strong evidence of risky public posture, such as missing core browser defenses or matched high-impact vulnerable versions.

### `MEDIUM`

Used for meaningful hardening gaps, ambiguous but important security posture problems, or detected internal URLs.

### `LOW`

Used for hardening improvements and weak-but-common misconfigurations.

### `INFO`

Used for observations that do not imply risk by themselves.

## Pull Request Checklist

Before submitting:

- [ ] The change stays within Porcupine's no-auth/free scope.
- [ ] The change does not add active discovery.
- [ ] The change does not add exploit payloads.
- [ ] The request budget is unchanged or clearly justified.
- [ ] `node --check server.js` passes.
- [ ] `node --check` passes for changed scanner files.
- [ ] UI output is escaped before insertion into the DOM.
- [ ] Findings include evidence and remediation.
- [ ] Documentation is updated if behavior changed.

## Product Boundary

If you are unsure whether a feature belongs in Porcupine, ask this:

```text
Would I be comfortable letting any unauthenticated internet user run this against a third-party public website?
```

If the answer is not clearly yes, the feature belongs behind login in the full application.

