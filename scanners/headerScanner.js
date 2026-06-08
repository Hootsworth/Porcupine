const { finding } = require('./finding');

const SECURITY_HEADERS = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy'
];

async function scanHttpHeaders(target) {
  const result = {
    name: 'HeaderScanner',
    attempts: 0,
    reachable: false,
    status: null,
    headers: {},
    body: '',
    findings: []
  };

  const requestHeaders = {
    'User-Agent': 'Porcupine-FreeScanner/1.0'
  };

  let lastError = null;
  for (let i = 0; i < 2; i++) {
    result.attempts++;
    try {
      const response = await fetch(target, {
        method: 'GET',
        headers: requestHeaders,
        redirect: 'follow',
        signal: AbortSignal.timeout(7000)
      });
      result.reachable = true;
      result.status = response.status;
      response.headers.forEach((value, key) => {
        result.headers[key.toLowerCase()] = value;
      });
      result.body = await response.text();
      lastError = null;
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (lastError) {
    result.error = lastError.message;
    result.findings.push(finding(
      'HTTP-UNREACHABLE',
      'Target HTTP Request Failed',
      'INFO',
      'Headers',
      lastError.message,
      'Verify the URL and network reachability.'
    ));
    return result;
  }

  for (const header of SECURITY_HEADERS) {
    if (!result.headers[header]) {
      const severity = header === 'content-security-policy' || header === 'strict-transport-security' ? 'HIGH' : 'LOW';
      result.findings.push(finding(
        `HEADER-MISSING-${header.toUpperCase()}`,
        `Missing ${header} Header`,
        severity,
        'Headers',
        `${header}: missing`,
        `Add a well-scoped ${header} header at the web server or application edge.`
      ));
    }
  }

  const csp = result.headers['content-security-policy'] || '';
  if (/unsafe-inline|unsafe-eval|\*/i.test(csp)) {
    result.findings.push(finding(
      'HEADER-WEAK-CSP',
      'Weak Content Security Policy',
      'MEDIUM',
      'Headers',
      csp,
      'Remove unsafe directives and allow only trusted script/style origins.'
    ));
  }

  return result;
}

module.exports = { scanHttpHeaders };
