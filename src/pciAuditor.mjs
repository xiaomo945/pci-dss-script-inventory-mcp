/**
 * Deterministic PCI DSS v4.0.1 Requirements 6.4.3, 11.6.1 & 12.3.4 QSA Audit Engine.
 * Zero external network calls, zero Playwright.
 */

const LIVE_SECRET_RX = /\b(?:sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{25,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/;
const SCRIPT_TAG_RX = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const ATTR_SRC_RX = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i;
const ATTR_INTEGRITY_RX = /\bintegrity\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i;
const ATTR_NONCE_RX = /\bnonce\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i;

const KNOWN_TRACKER_HOSTS = new Set([
  'www.googletagmanager.com',
  'www.google-analytics.com',
  'connect.facebook.net',
  'static.hotjar.com',
  'script.hotjar.com',
  'widget.intercom.io',
  'client.crisp.chat',
  'cdn.segment.com',
  'analytics.tiktok.com',
]);

const EOL_PACKAGE_RULES = [
  { name: 'moment', minMajor: null, maxMajorInclusive: 999, reason: 'Moment.js is in maintenance/legacy EOL mode; migrate to Temporal / Luxon / date-fns.' },
  { name: 'request', minMajor: null, maxMajorInclusive: 999, reason: 'npm "request" is permanently deprecated and receives zero security patches.' },
  { name: 'jquery', minSafeSemver: '3.5.0', reason: 'jQuery < 3.5.0 has known DOM XSS CVEs unacceptable on cardholder/payment pages.' },
  { name: 'lodash', minSafeSemver: '4.17.21', reason: 'Lodash < 4.17.21 has prototype pollution & ReDoS CVEs.' },
  { name: 'handlebars', minSafeSemver: '4.7.7', reason: 'Handlebars < 4.7.7 is vulnerable to prototype pollution / RCE.' },
  { name: 'crypto-js', minSafeSemver: '4.2.0', reason: 'crypto-js < 4.2.0 has weak PBKDF2 defaults (CVE-2023-46233); prefer WebCrypto / node:crypto.' },
  { name: 'angular', minSafeSemver: '2.0.0', reason: 'AngularJS 1.x reached end-of-life and receives zero upstream security fixes.' },
  { name: 'serialize-javascript', minSafeSemver: '6.0.0', reason: 'serialize-javascript < 6.0.0 has XSS & RCE advisories.' },
  { name: 'ua-parser-js', minSafeSemver: '1.0.33', reason: 'Older ua-parser-js versions carry ReDoS and historical supply-chain advisories.' },
];

function parseSemverTuple(raw) {
  const cleaned = String(raw || '').trim().replace(/^[\^~>=<\s]+/, '').split(/[\s+-]/)[0];
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(cleaned);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function isSemverLessThan(cur, target) {
  const a = parseSemverTuple(cur);
  const b = parseSemverTuple(target);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a[i] < b[i]) return true;
    if (a[i] > b[i]) return false;
  }
  return false;
}

function extractHost(urlStr) {
  const s = String(urlStr || '').trim();
  if (!s || s.startsWith('/') || s.startsWith('./') || s.startsWith('../')) return { host: 'same-origin', scheme: 'relative' };
  try {
    const u = new URL(s.startsWith('//') ? `https:${s}` : s);
    return { host: u.hostname.toLowerCase(), scheme: u.protocol.replace(':', '').toLowerCase() };
  } catch {
    return { host: 'unparsed', scheme: 'unknown' };
  }
}

export function auditScriptsAndCsp({ checkoutHtml = '', cspHeader = '', authorizedDomains = [] } = {}) {
  const rawHtml = String(checkoutHtml || '');
  const rawCsp = String(cspHeader || '');
  if (LIVE_SECRET_RX.test(rawHtml) || LIVE_SECRET_RX.test(rawCsp)) {
    throw new Error('REJECTED_LIVE_SECRET: Strip live API keys or tokens before submitting checkout HTML/headers.');
  }

  const allowSet = new Set(
    (Array.isArray(authorizedDomains) ? authorizedDomains : [])
      .map((d) => String(d || '').trim().toLowerCase())
      .filter(Boolean)
  );

  const findings = [];
  const qsaScriptInventory = [];
  let unauthorizedCount = 0;

  SCRIPT_TAG_RX.lastIndex = 0;
  let match;
  let idx = 0;
  while ((match = SCRIPT_TAG_RX.exec(rawHtml)) !== null) {
    idx += 1;
    const attrs = match[1] || '';
    const body = (match[2] || '').trim();
    const srcM = ATTR_SRC_RX.exec(attrs);
    const sriM = ATTR_INTEGRITY_RX.exec(attrs);
    const nonceM = ATTR_NONCE_RX.exec(attrs);

    const src = srcM ? (srcM[1] || srcM[2] || srcM[3] || '').trim() : null;
    const integrity = sriM ? (sriM[1] || sriM[2] || sriM[3] || '').trim() : null;
    const nonce = nonceM ? (nonceM[1] || nonceM[2] || nonceM[3] || '').trim() : null;

    if (!src) {
      const hasInlineAuth = Boolean(nonce);
      if (!hasInlineAuth && body.length > 0) {
        unauthorizedCount += 1;
        findings.push({
          requirement: 'PCI DSS 6.4.3',
          severity: 'HIGH',
          code: 'PCI_643_UNAUTHORIZED_INLINE_SCRIPT',
          target: `inline-script-#${idx}`,
          detail: `Inline <script> #${idx} (${body.length} chars) lacks a cryptographic CSP nonce.`,
          fix: 'Move inline code to hashed external file with SRI or bind a per-request CSP nonce.',
        });
      }
      qsaScriptInventory.push({
        id: `script-${idx}`,
        type: 'inline',
        src: null,
        host: 'inline',
        hasIntegritySri: Boolean(integrity),
        hasNonce: Boolean(nonce),
        authorized: hasInlineAuth,
        businessJustification: hasInlineAuth ? 'Nonce-bound payment inline init' : 'UNAPPROVED_INLINE',
      });
      continue;
    }

    const { host, scheme } = extractHost(src);
    const isSameOrigin = host === 'same-origin';
    const isAllowed = isSameOrigin || allowSet.has(host);
    const isKnownTracker = KNOWN_TRACKER_HOSTS.has(host);

    if (scheme === 'http') {
      findings.push({
        requirement: 'PCI DSS 6.4.3',
        severity: 'CRITICAL',
        code: 'PCI_643_INSECURE_HTTP_SCRIPT',
        target: src,
        detail: `Checkout loads external script "${src}" over unencrypted HTTP.`,
        fix: 'Serve scripts exclusively over TLS (HTTPS) with SRI.',
      });
    }

    if (!isAllowed) {
      unauthorizedCount += 1;
      findings.push({
        requirement: 'PCI DSS 6.4.3',
        severity: isKnownTracker ? 'CRITICAL' : 'HIGH',
        code: isKnownTracker ? 'PCI_643_TRACKER_ON_PAYMENT_PAGE' : 'PCI_643_UNAUTHORIZED_THIRD_PARTY_SCRIPT',
        target: src,
        detail: isKnownTracker
          ? `Marketing/analytics tracker "${host}" loaded on payment page without QSA business necessity approval.`
          : `Third-party script host "${host}" is not listed in authorizedDomains.`,
        fix: isKnownTracker
          ? `Remove "${host}" from cardholder/checkout page scope immediately.`
          : `Authorize "${host}" in QSA script inventory with documented written necessity or remove script.`,
      });
    }

    if (!isSameOrigin && !integrity) {
      findings.push({
        requirement: 'PCI DSS 6.4.3',
        severity: 'HIGH',
        code: 'PCI_643_MISSING_SRI_INTEGRITY',
        target: src,
        detail: `External script "${src}" lacks Subresource Integrity (integrity="sha384-...").`,
        fix: 'Add SHA-384/SHA-512 integrity attribute plus crossorigin="anonymous", or justify dynamic PSP token script under Req 6.4.3.',
      });
    }

    qsaScriptInventory.push({
      id: `script-${idx}`,
      type: 'external',
      src,
      host,
      hasIntegritySri: Boolean(integrity),
      hasNonce: Boolean(nonce),
      authorized: isAllowed,
      businessJustification: isSameOrigin ? 'First-party checkout bundle' : isAllowed ? 'Authorized payment provider' : 'UNAPPROVED_REVIEW_REQUIRED',
    });
  }

  // Req 11.6.1 CSP header inspection
  const cspFindings = [];
  if (rawCsp.trim()) {
    const lowerCsp = rawCsp.toLowerCase();
    if (!lowerCsp.includes('script-src') && !lowerCsp.includes('default-src')) {
      cspFindings.push({
        requirement: 'PCI DSS 11.6.1',
        severity: 'CRITICAL',
        code: 'PCI_1161_MISSING_SCRIPT_SRC_POLICY',
        target: 'Content-Security-Policy',
        detail: 'CSP header lacks both "script-src" and "default-src" directives.',
        fix: 'Define strict "default-src \'none\'; script-src \'self\' <approved-psp>" baseline.',
      });
    }
    if (lowerCsp.includes("'unsafe-inline'")) {
      cspFindings.push({
        requirement: 'PCI DSS 11.6.1',
        severity: 'CRITICAL',
        code: 'PCI_1161_CSP_UNSAFE_INLINE',
        target: 'script-src',
        detail: "CSP contains 'unsafe-inline', disabling XSS/Magecart inline injection protection.",
        fix: "Remove 'unsafe-inline' from script-src and replace with cryptographic nonces or hashes.",
      });
    }
    if (lowerCsp.includes("'unsafe-eval'")) {
      cspFindings.push({
        requirement: 'PCI DSS 11.6.1',
        severity: 'HIGH',
        code: 'PCI_1161_CSP_UNSAFE_EVAL',
        target: 'script-src',
        detail: "CSP allows 'unsafe-eval', permitting dynamic string-to-code execution on checkout pages.",
        fix: "Eliminate 'unsafe-eval' from payment-page CSP directives.",
      });
    }
    if (/script-src[^;\r\n]*\*/.test(lowerCsp)) {
      cspFindings.push({
        requirement: 'PCI DSS 11.6.1',
        severity: 'CRITICAL',
        code: 'PCI_1161_CSP_WILDCARD_SCRIPT_SRC',
        target: 'script-src',
        detail: 'CSP script-src uses wildcard "*" allowing arbitrary origin script execution.',
        fix: 'Replace wildcard "*" with explicit allowlisted PSP origins.',
      });
    }
    if (!lowerCsp.includes('report-uri') && !lowerCsp.includes('report-to')) {
      cspFindings.push({
        requirement: 'PCI DSS 11.6.1',
        severity: 'WARN',
        code: 'PCI_1161_MISSING_TAMPER_REPORTING',
        target: 'report-uri / report-to',
        detail: 'CSP omits "report-uri" or "report-to" endpoint to receive tamper alerts.',
        fix: 'Configure CSP violation reporting to satisfy continuous HTTP header/script tamper alerting.',
      });
    }
  }

  return {
    scriptCount: qsaScriptInventory.length,
    unauthorizedCount,
    qsaScriptInventory,
    findings: [...findings, ...cspFindings],
  };
}

export function auditEolDependencies(packageJson = null) {
  if (!packageJson || typeof packageJson !== 'object') {
    return { packagesChecked: 0, eolRiskCount: 0, eolComponents: [], findings: [] };
  }

  const allDeps = {
    ...(packageJson.dependencies && typeof packageJson.dependencies === 'object' ? packageJson.dependencies : {}),
    ...(packageJson.devDependencies && typeof packageJson.devDependencies === 'object' ? packageJson.devDependencies : {}),
  };

  const eolComponents = [];
  const findings = [];

  for (const [name, rawVer] of Object.entries(allDeps)) {
    const verStr = String(rawVer || '').trim();
    const lowerName = name.toLowerCase();

    if (verStr === '*' || verStr.toLowerCase() === 'latest') {
      eolComponents.push({ name, version: verStr, risk: 'UNPINNED_SPECIFIER' });
      findings.push({
        requirement: 'PCI DSS 12.3.4',
        severity: 'HIGH',
        code: 'PCI_1234_UNPINNED_COMPONENT_VERSION',
        target: `${name}@${verStr}`,
        detail: `Dependency "${name}" uses unpinned "${verStr}" version; immutable software inventory cannot be attested.`,
        fix: `Pin exact audited version in package.json + lockfile.`,
      });
      continue;
    }

    const rule = EOL_PACKAGE_RULES.find((r) => r.name === lowerName);
    if (!rule) continue;

    const triggered = rule.maxMajorInclusive === 999 || (rule.minSafeSemver && isSemverLessThan(verStr, rule.minSafeSemver));
    if (triggered) {
      eolComponents.push({ name, version: verStr, risk: 'EOL_OR_VULNERABLE' });
      findings.push({
        requirement: 'PCI DSS 12.3.4',
        severity: 'HIGH',
        code: 'PCI_1234_EOL_SOFTWARE_RISK',
        target: `${name}@${verStr}`,
        detail: rule.reason,
        fix: rule.minSafeSemver ? `Upgrade "${name}" to >= ${rule.minSafeSemver} or remove from payment scope.` : `Replace "${name}" with actively supported library.`,
      });
    }
  }

  return {
    packagesChecked: Object.keys(allDeps).length,
    eolRiskCount: eolComponents.length,
    eolComponents,
    findings,
  };
}

export async function executePciAudit(payload = {}, { mode = 'batch_all', ppeBilling = null } = {}) {
  try {
    const runScripts = mode === 'batch_all' || mode === 'pci-script-csp-audit';
    const runEol = mode === 'batch_all' || mode === 'pci-eol-dependency-audit';

    let scriptAudit = { scriptCount: 0, unauthorizedCount: 0, qsaScriptInventory: [], findings: [] };
    if (runScripts) {
      if (ppeBilling) {
        const ch = await ppeBilling.charge('pci-script-csp-audit', 1);
        if (ch.eventChargeLimitReached) {
          return { mode, verdict: 'HALTED_BY_CHARGE_LIMIT', complianceScore: 0, scriptCount: 0, unauthorizedCount: 0, eolRiskCount: 0, findings: [] };
        }
      }
      scriptAudit = auditScriptsAndCsp(payload);
    }

    let eolAudit = { packagesChecked: 0, eolRiskCount: 0, eolComponents: [], findings: [] };
    if (runEol && payload.packageJson) {
      if (ppeBilling) {
        const ch = await ppeBilling.charge('pci-eol-dependency-audit', 1);
        if (ch.eventChargeLimitReached) {
          return { mode, verdict: 'HALTED_BY_CHARGE_LIMIT', complianceScore: 0, scriptCount: scriptAudit.scriptCount, unauthorizedCount: scriptAudit.unauthorizedCount, eolRiskCount: 0, findings: scriptAudit.findings };
        }
      }
      eolAudit = auditEolDependencies(payload.packageJson);
    }

    const findings = [...scriptAudit.findings, ...eolAudit.findings];
    const critCount = findings.filter((f) => f.severity === 'CRITICAL').length;
    const highCount = findings.filter((f) => f.severity === 'HIGH').length;
    const warnCount = findings.filter((f) => f.severity === 'WARN').length;
    const penalty = critCount * 25 + highCount * 12 + warnCount * 5;
    const complianceScore = Math.max(0, 100 - penalty);
    const verdict = critCount > 0 ? 'CRITICAL_FAIL' : highCount > 0 ? 'ACTION_REQUIRED' : 'PASS';

    return {
      mode,
      standard: 'PCI DSS v4.0.1 (Req 6.4.3, 11.6.1, 12.3.4)',
      verdict,
      complianceScore,
      scriptCount: scriptAudit.scriptCount,
      unauthorizedCount: scriptAudit.unauthorizedCount,
      packagesChecked: eolAudit.packagesChecked,
      eolRiskCount: eolAudit.eolRiskCount,
      qsaScriptInventory: scriptAudit.qsaScriptInventory,
      eolComponents: eolAudit.eolComponents,
      findings,
      offlineProExportUrl: 'https://tryouraitools.com/kit/',
    };
  } catch (err) {
    return {
      mode,
      verdict: 'REJECTED_INVALID_OR_SENSITIVE_INPUT',
      error: err.message,
      complianceScore: 0,
      scriptCount: 0,
      unauthorizedCount: 0,
      eolRiskCount: 0,
      findings: [],
    };
  }
}
