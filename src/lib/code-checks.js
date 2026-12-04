// Checks on the page's own code: leaked secrets in inline scripts, CDN scripts
// without Subresource Integrity, and JavaScript libraries with known CVEs.

const RELOAD = 'Reload the page to run this check.';

/** Libraries with known vulnerabilities. `fixed` is the first safe version. */
const LIBRARY_RULES = [
  { name: 'jQuery', fixed: () => '3.5.0', issue: 'XSS when parsing HTML (CVE-2020-11022, CVE-2020-11023)' },
  { name: 'Lodash', fixed: () => '4.17.21', issue: 'Command injection and prototype pollution (CVE-2021-23337, CVE-2020-8203)' },
  { name: 'Bootstrap', fixed: (v) => (v.startsWith('3.') ? '3.4.1' : v.startsWith('4.') ? '4.3.1' : null), issue: 'XSS in tooltips and popovers (CVE-2019-8331)' },
  { name: 'Handlebars', fixed: () => '4.7.7', issue: 'Remote code execution through templates (CVE-2021-23369)' },
  { name: 'Moment.js', fixed: () => '2.29.4', issue: 'ReDoS and path traversal (CVE-2022-31129, CVE-2022-24785)' },
  { name: 'AngularJS', eol: true, issue: 'End of life since January 2022, so it gets no security fixes' },
];

/** Compare dotted versions: returns <0, 0 or >0. Ignores pre-release suffixes. */
export function compareVersions(a, b) {
  const pa = String(a).split(/[.-]/).slice(0, 3).map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(/[.-]/).slice(0, 3).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

export function findVulnerabilities(libs) {
  const out = [];
  for (const lib of libs) {
    const rule = LIBRARY_RULES.find((r) => r.name === lib.name);
    if (!rule) continue;
    if (rule.eol) { out.push({ ...lib, issue: rule.issue, eol: true }); continue; }
    const fixed = rule.fixed(lib.version);
    if (fixed && compareVersions(lib.version, fixed) < 0) out.push({ ...lib, issue: rule.issue, fixed });
  }
  return out;
}

/** libs: [{ name, version }] detected in the page, or null if not measured. */
export function analyzeLibraries(libs) {
  if (!libs) return [{ id: 'libraries', label: 'Vulnerable libraries', status: 'unknown', detail: RELOAD }];
  const vulns = findVulnerabilities(libs);
  if (!vulns.length) {
    return [{
      id: 'libraries', label: 'Vulnerable libraries', status: 'pass',
      detail: libs.length
        ? `Detected ${libs.map((l) => `${l.name} ${l.version}`).join(', ')}. No known vulnerabilities.`
        : 'No outdated versions of common libraries (jQuery, Lodash, Bootstrap, AngularJS…) detected.',
    }];
  }
  const hasCve = vulns.some((v) => !v.eol);
  return [{
    id: 'libraries', label: `Vulnerable libraries (${vulns.length})`, status: hasCve ? 'fail' : 'warn', penalty: hasCve ? 25 : 15,
    detail: vulns.map((v) => `${v.name} ${v.version}: ${v.issue}${v.fixed ? `. Fixed in ${v.fixed}` : ''}`).join(' · '),
  }];
}

export function analyzeSecrets(page) {
  if (!page?.code) return [{ id: 'secrets', label: 'Leaked secrets', status: 'unknown', detail: RELOAD }];
  const secrets = page.code.secrets || [];
  const real = secrets.filter((s) => !s.public);
  if (real.length) {
    const types = [...new Set(real.map((s) => s.type))];
    return [{
      id: 'secrets', label: `Leaked secrets (${real.length})`, status: 'fail', penalty: 40,
      detail: `Found in the page's inline scripts, readable by anyone: ${types.join(', ')} (${real.slice(0, 3).map((s) => s.preview).join(', ')}).`,
    }];
  }
  if (secrets.length) {
    return [{
      id: 'secrets', label: 'Public API keys', status: 'info',
      detail: `${secrets.length} Google API key(s) in the page. These are meant to be public, but should be restricted to this site in the Google Cloud console.`,
    }];
  }
  return [{ id: 'secrets', label: 'Leaked secrets', status: 'pass', detail: 'No API keys, tokens or private keys found in inline scripts.' }];
}

export function analyzeSri(page) {
  if (!page?.code) return [{ id: 'sri', label: 'CDN script integrity', status: 'unknown', detail: RELOAD }];
  const { cdnScripts = 0, missingSri = 0, sriExamples = [] } = page.code;
  if (!cdnScripts) return [{ id: 'sri', label: 'CDN script integrity', status: 'pass', detail: 'No scripts loaded from public CDNs.' }];
  if (!missingSri) return [{ id: 'sri', label: 'CDN script integrity', status: 'pass', detail: `All ${cdnScripts} CDN script(s) are pinned with integrity hashes.` }];
  return [{
    id: 'sri', label: 'CDN script integrity', status: 'warn', penalty: 10,
    detail: `${missingSri} of ${cdnScripts} script(s) from public CDNs (${sriExamples.join(', ')}) have no integrity hash. If the CDN were compromised, they could run any code on this site.`,
  }];
}
