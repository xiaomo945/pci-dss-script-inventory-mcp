import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditEolDependencies, auditScriptsAndCsp, executePciAudit } from '../src/pciAuditor.mjs';
import { handleMcpJsonRpc } from '../src/mcpServer.mjs';
import { runPciActor } from '../src/main.mjs';

test('PCI DSS 6.4.3 & 11.6.1 engine catches unauthorized trackers, missing SRI & unsafe-inline CSP', () => {
  const res = auditScriptsAndCsp({
    checkoutHtml: [
      '<script src="https://js.stripe.com/v3/" integrity="sha384-ok" crossorigin="anonymous"></script>',
      '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>',
      '<script>console.log("unapproved inline");</script>',
    ].join('\n'),
    cspHeader: "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' *",
    authorizedDomains: ['js.stripe.com'],
  });

  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('PCI_643_TRACKER_ON_PAYMENT_PAGE'));
  assert.ok(codes.has('PCI_643_MISSING_SRI_INTEGRITY'));
  assert.ok(codes.has('PCI_643_UNAUTHORIZED_INLINE_SCRIPT'));
  assert.ok(codes.has('PCI_1161_CSP_UNSAFE_INLINE'));
  assert.ok(codes.has('PCI_1161_CSP_WILDCARD_SCRIPT_SRC'));
  assert.equal(res.unauthorizedCount, 2);
});

test('PCI DSS 12.3.4 engine detects EOL and unpinned frontend packages', () => {
  const res = auditEolDependencies({
    dependencies: {
      stripe: '^16.0.0',
      lodash: '4.17.19',
      moment: '2.29.4',
      jquery: '3.4.1',
      mystery: '*',
    },
  });
  assert.equal(res.eolRiskCount, 4);
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('PCI_1234_EOL_SOFTWARE_RISK'));
  assert.ok(codes.has('PCI_1234_UNPINNED_COMPONENT_VERSION'));
});

test('PCI Actor fail-closed secret guard & PPE charge limit halt work accurately', async () => {
  const syntheticKey = ['sk', 'live', '1234567890abcdefghijklmnop'].join('_');
  const blocked = await executePciAudit({
    checkoutHtml: `<script>const k = "${syntheticKey}";</script>`,
  });
  assert.equal(blocked.verdict, 'REJECTED_INVALID_OR_SENSITIVE_INPUT');

  const tmpStorage = fs.mkdtempSync(path.join(os.tmpdir(), 'pci-actor-'));
  try {
    const mockSdk = {
      charged: [],
      async init() {},
      async charge({ eventName, count }) {
        this.charged.push({ eventName, count });
        return { eventChargeLimitReached: eventName === 'pci-script-csp-audit' };
      },
      async pushData() {},
      async setValue() {},
      async exit() {},
    };
    const out = await runPciActor({
      input: {
        mode: 'batch_all',
        checkoutHtml: '<script src="https://js.stripe.com/v3/" integrity="sha384-ok"></script>',
        cspHeader: "Content-Security-Policy: default-src 'self'; script-src 'self' https://js.stripe.com; report-uri /csp",
        authorizedDomains: ['js.stripe.com'],
        packageJson: { dependencies: { lodash: '4.17.19' } },
      },
      storageDir: tmpStorage,
      actorSdk: mockSdk,
    });
    assert.equal(out.ppeSummary.haltedByChargeLimit, true);
    assert.equal(out.results[0].verdict, 'HALTED_BY_CHARGE_LIMIT');
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC initialize, tools/list, and tools/call execute end-to-end', async () => {
  const initRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(initRes.result.serverInfo.name, 'pci-dss-script-inventory-mcp');

  const listRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(listRes.result.tools.length, 2);

  const callRes = await handleMcpJsonRpc({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'pci-script-csp-audit',
      arguments: {
        checkoutHtml: '<script src="https://js.stripe.com/v3/" integrity="sha384-abc"></script>',
        cspHeader: "Content-Security-Policy: default-src 'self'; script-src 'self' https://js.stripe.com; report-to csp-endpoint",
        authorizedDomains: ['js.stripe.com'],
      },
    },
  });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.verdict, 'PASS');
  assert.equal(parsed.complianceScore, 100);
});
