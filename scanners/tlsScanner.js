const tls = require('tls');
const { finding } = require('./finding');

function scanTls(hostname) {
  return new Promise(resolve => {
    const result = {
      name: 'TLSSScanner',
      attempted: true,
      protocol: null,
      cipher: null,
      authorized: false,
      certificate: null,
      findings: []
    };

    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false
    }, () => {
      result.protocol = socket.getProtocol();
      const cipher = socket.getCipher();
      result.cipher = cipher ? cipher.name : null;
      result.authorized = socket.authorized;
      result.authorizationError = socket.authorizationError || null;

      const cert = socket.getPeerCertificate();
      if (cert && Object.keys(cert).length) {
        result.certificate = {
          subject: cert.subject?.CN || '',
          issuer: cert.issuer?.O || cert.issuer?.CN || '',
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          fingerprint: cert.fingerprint
        };
        const expiresMs = Date.parse(cert.valid_to);
        if (!Number.isNaN(expiresMs)) {
          const daysLeft = Math.round((expiresMs - Date.now()) / 86400000);
          result.certificate.daysLeft = daysLeft;
          if (daysLeft < 0) {
            result.findings.push(finding('TLS-EXPIRED', 'TLS Certificate Expired', 'HIGH', 'TLS', cert.valid_to, 'Renew the certificate immediately.'));
          } else if (daysLeft < 30) {
            result.findings.push(finding('TLS-EXPIRING', 'TLS Certificate Expires Soon', 'LOW', 'TLS', `${daysLeft} days left`, 'Renew before expiry.'));
          }
        }
      }

      if (!result.authorized) {
        result.findings.push(finding(
          'TLS-CHAIN-INVALID',
          'TLS Certificate Chain Not Fully Trusted',
          'MEDIUM',
          'TLS',
          result.authorizationError || 'not authorized',
          'Install a publicly trusted certificate and complete intermediate chain.'
        ));
      }

      if (/TLSv1(\.1)?$/i.test(result.protocol || '')) {
        result.findings.push(finding('TLS-OLD-PROTOCOL', 'Old TLS Protocol Negotiated', 'HIGH', 'TLS', result.protocol, 'Disable TLS 1.0 and TLS 1.1.'));
      }

      socket.end();
      resolve(result);
    });

    socket.setTimeout(5000);
    socket.on('timeout', () => {
      result.error = 'TLS connection timeout';
      socket.destroy();
      resolve(result);
    });
    socket.on('error', err => {
      result.error = err.message;
      resolve(result);
    });
  });
}

module.exports = { scanTls };
