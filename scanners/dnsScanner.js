const dns = require('dns').promises;
const { finding } = require('./finding');

async function scanDns(hostname) {
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA'];
  const result = {
    name: 'DNSScanner',
    records: {},
    lookupCount: 0,
    findings: []
  };

  for (const type of types) {
    result.lookupCount++;
    try {
      const records = await dns.resolve(hostname, type);
      if (type === 'MX') {
        result.records[type] = records.map(r => `${r.exchange} priority ${r.priority}`);
      } else if (type === 'SOA') {
        result.records[type] = [`${records.nsname} serial ${records.serial}`];
      } else if (type === 'TXT') {
        result.records[type] = records.map(r => Array.isArray(r) ? r.join(' ') : r);
      } else if (type === 'CAA') {
        result.records[type] = records.map(r => `${r.tag} ${r.value || r.issue || r.issuewild || ''}`.trim());
      } else {
        result.records[type] = Array.isArray(records) ? records : [records];
      }
    } catch (err) {
      result.records[type] = [];
    }
  }

  if (!result.records.NS.length) {
    result.findings.push(finding('DNS-NO-NS', 'No NS Records Found', 'MEDIUM', 'DNS', 'NS lookup returned no records', 'Confirm authoritative DNS is correctly configured.'));
  }
  if (!result.records.CAA.length) {
    result.findings.push(finding('DNS-NO-CAA', 'CAA Records Missing', 'LOW', 'DNS', 'CAA lookup returned no records', 'Publish CAA records to constrain certificate issuance.'));
  }

  return result;
}

module.exports = { scanDns };
