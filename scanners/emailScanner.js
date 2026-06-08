const dns = require('dns').promises;
const { finding } = require('./finding');

const DKIM_SELECTORS = ['default', 'selector1', 'selector2', 'google', 'k1', 'mail', 'sendgrid'];

async function scanEmailSecurity(hostname, dnsResult) {
  const result = {
    name: 'EmailScanner',
    lookupCount: 0,
    spf: false,
    dmarc: false,
    dkim: false,
    mx: dnsResult.records.MX || [],
    dkimSelectorsChecked: DKIM_SELECTORS,
    dkimRecords: [],
    findings: []
  };

  const txtRecords = dnsResult.records.TXT || [];
  result.spfRecord = txtRecords.find(r => /v=spf1/i.test(r)) || null;
  result.spf = !!result.spfRecord;

  result.lookupCount++;
  try {
    const dmarc = await dns.resolve(`_dmarc.${hostname}`, 'TXT');
    result.dmarcRecord = dmarc.map(r => Array.isArray(r) ? r.join(' ') : r).join(' ');
    result.dmarc = /v=DMARC1/i.test(result.dmarcRecord);
  } catch (err) {}

  await Promise.all(DKIM_SELECTORS.map(async selector => {
    result.lookupCount++;
    try {
      const records = await dns.resolve(`${selector}._domainkey.${hostname}`, 'TXT');
      const flat = records.map(r => Array.isArray(r) ? r.join(' ') : r);
      const dkim = flat.find(r => /v=DKIM1|p=/i.test(r));
      if (dkim) {
        result.dkim = true;
        result.dkimRecords.push({ selector, record: dkim.slice(0, 180) });
      }
    } catch (err) {}
  }));

  if (!result.mx.length) {
    result.findings.push(finding('EMAIL-NO-MX', 'MX Records Missing', 'MEDIUM', 'Email Security', 'No MX records found', 'Publish MX records if the domain sends or receives mail.'));
  }
  if (!result.spf) {
    result.findings.push(finding('EMAIL-NO-SPF', 'SPF Record Missing', 'LOW', 'Email Security', 'v=spf1 not found in TXT records', 'Publish SPF to define authorized senders.'));
  }
  if (!result.dmarc) {
    result.findings.push(finding('EMAIL-NO-DMARC', 'DMARC Record Missing', 'MEDIUM', 'Email Security', '_dmarc TXT record not found', 'Publish DMARC and move toward quarantine or reject after monitoring.'));
  }
  if (!result.dkim) {
    result.findings.push(finding('EMAIL-NO-DKIM', 'DKIM Not Detected', 'LOW', 'Email Security', `Checked selectors: ${DKIM_SELECTORS.join(', ')}`, 'Enable DKIM signing for outbound mail providers.'));
  }

  return result;
}

module.exports = { scanEmailSecurity };
