const { finding } = require('./finding');

const CVES = {
  apache: [
    { id: 'CVE-2021-41773', affected: '2.4.49', severity: 'CRITICAL', title: 'Apache path traversal/RCE in 2.4.49' },
    { id: 'CVE-2021-42013', affected: '2.4.50', severity: 'CRITICAL', title: 'Apache path traversal/RCE in 2.4.50' }
  ],
  nginx: [
    { id: 'CVE-2021-23017', affectedBelow: '1.20.1', severity: 'HIGH', title: 'nginx resolver off-by-one vulnerability' }
  ],
  php: [
    { id: 'CVE-2024-4577', affectedBelow: '8.3.8', severity: 'CRITICAL', title: 'PHP CGI argument injection risk on affected branches' }
  ],
  wordpress: [
    { id: 'CVE-2022-3590', affectedBelow: '6.0.3', severity: 'HIGH', title: 'WordPress core SSRF in older versions' }
  ],
  jquery: [
    { id: 'CVE-2020-11022', affectedBelow: '3.5.0', severity: 'MEDIUM', title: 'jQuery HTML parsing XSS in older versions' },
    { id: 'CVE-2019-11358', affectedBelow: '3.4.0', severity: 'MEDIUM', title: 'jQuery prototype pollution in older versions' }
  ],
  react: [
    { id: 'CVE-2018-6341', affectedBelow: '16.0.0', severity: 'MEDIUM', title: 'React custom protocol handler XSS risk in old versions' }
  ]
};

function semverParts(version) {
  return String(version || '').replace(/[^\d.]/g, '').split('.').map(n => Number(n || 0));
}

function lt(a, b) {
  const av = semverParts(a);
  const bv = semverParts(b);
  for (let i = 0; i < Math.max(av.length, bv.length); i++) {
    if ((av[i] || 0) < (bv[i] || 0)) return true;
    if ((av[i] || 0) > (bv[i] || 0)) return false;
  }
  return false;
}

function matchCves(technologies) {
  const matches = [];
  const findings = [];

  for (const tech of technologies || []) {
    const key = String(tech.name || '').toLowerCase().replace('.js', '').replace('microsoft-', '');
    const list = CVES[key] || [];
    for (const cve of list) {
      const affected = tech.version
        ? (cve.affected ? tech.version === cve.affected : lt(tech.version, cve.affectedBelow))
        : false;
      const match = { technology: tech.name, version: tech.version || 'unknown', affected, ...cve };
      matches.push(match);
      if (affected) {
        findings.push(finding(
          `CVE-${cve.id}`,
          cve.title,
          cve.severity,
          'CVE Matching',
          `${tech.name} ${tech.version} matched ${cve.id}`,
          `Upgrade ${tech.name} to a version not affected by ${cve.id}.`
        ));
      }
    }
  }

  return { name: 'CVEMatching', matches, findings };
}

module.exports = { matchCves };
