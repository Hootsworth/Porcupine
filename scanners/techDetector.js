function detectTech(html, headers) {
  const text = `${html || ''} ${JSON.stringify(headers || {})}`;
  const technologies = [];
  const add = (name, category, version = null) => {
    if (!technologies.some(t => t.name === name)) technologies.push({ name, category, version });
  };

  const server = headers.server || '';
  const poweredBy = headers['x-powered-by'] || '';
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i)?.[1] || '';

  const apache = server.match(/Apache\/([\d.]+)/i);
  const nginx = server.match(/nginx\/([\d.]+)/i);
  const iis = server.match(/Microsoft-IIS\/([\d.]+)/i);
  const php = poweredBy.match(/PHP\/([\d.]+)/i);
  const jquery = html.match(/jquery[.-]([\d.]+)(?:\.min)?\.js/i);
  const bootstrap = html.match(/bootstrap[.-]([\d.]+)(?:\.min)?\.(?:css|js)/i);
  const react = html.match(/react[.-]([\d.]+)(?:\.min)?\.js/i);
  const vue = html.match(/vue[.-]([\d.]+)(?:\.min)?\.js/i);
  const angular = html.match(/angular[.-]([\d.]+)(?:\.min)?\.js/i);
  const wp = generator.match(/WordPress\s+([\d.]+)/i) || html.match(/wp-embed\.min\.js\?ver=([\d.]+)/i);

  if (apache) add('Apache', 'Web Server', apache[1]);
  else if (/apache/i.test(server)) add('Apache', 'Web Server');
  if (nginx) add('nginx', 'Web Server', nginx[1]);
  else if (/nginx/i.test(server)) add('nginx', 'Web Server');
  if (iis) add('Microsoft-IIS', 'Web Server', iis[1]);
  if (php) add('PHP', 'Language', php[1]);
  else if (/php/i.test(poweredBy)) add('PHP', 'Language');
  if (wp || /wp-content|wordpress/i.test(text)) add('WordPress', 'CMS', wp?.[1] || null);
  if (/drupal/i.test(text)) add('Drupal', 'CMS');
  if (/joomla/i.test(text)) add('Joomla', 'CMS');
  if (/__NEXT_DATA__|\/_next\//.test(text)) add('Next.js', 'Framework');
  if (react || /react-dom|data-reactroot/i.test(text)) add('React', 'Framework', react?.[1] || null);
  if (vue || /__vue__|data-v-/i.test(text)) add('Vue.js', 'Framework', vue?.[1] || null);
  if (angular || /ng-version|ng-app/i.test(text)) add('Angular', 'Framework', angular?.[1] || null);
  if (jquery) add('jQuery', 'Library', jquery[1]);
  if (bootstrap) add('Bootstrap', 'CSS Framework', bootstrap[1]);

  return { name: 'TechDetection', technologies, findings: [] };
}

module.exports = { detectTech };
