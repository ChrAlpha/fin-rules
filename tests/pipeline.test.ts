import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildDataset } from '../src/build.js';
import {
  checkDiffGuardrail,
  parseClassicalList,
  parseCspHeader,
  parseSpfRecord,
  parseV2flyDlc,
} from '../src/maintenance.js';
import { DomainSuffixTrie, minimizeDomainSet } from '../src/trie.js';
import { validateDataset, validateWorkspace } from '../src/validate.js';
import type { BundlesConfig, DenylistConfig, EntitySource } from '../src/types.js';

const ROOT_DIR = path.resolve(process.cwd());

describe('DomainSuffixTrie & minimizeDomainSet', () => {
  it('matches exact and subdomain suffixes and ignores unrelated domains', () => {
    const trie = new DomainSuffixTrie();
    trie.insert('chase.com');
    trie.insert('cloudfront.net', 'cloudfront.net (CDN)');

    expect(trie.findCoveringSuffix('chase.com')).toBe('chase.com');
    expect(trie.findCoveringSuffix('api.chase.com')).toBe('chase.com');
    expect(trie.findStrictParentSuffix('chase.com')).toBeUndefined();
    expect(trie.findStrictParentSuffix('api.chase.com')).toBe('chase.com');
    expect(trie.findCoveringSuffix('notchase.com')).toBeUndefined();
    expect(trie.findCoveringSuffix('d123.cloudfront.net')).toBe('cloudfront.net (CDN)');
  });

  it('prunes redundant subdomains and exact entries covered by suffixes', () => {
    const res = minimizeDomainSet([
      { domain: 'api.chase.com', type: 'suffix' },
      { domain: 'chase.com', type: 'suffix' },
      { domain: 'login.chase.com', type: 'exact' },
      { domain: 'bofa.com', type: 'suffix' },
      { domain: 'exact.example.org', type: 'exact' },
    ]);

    expect(res.suffix).toEqual(['bofa.com', 'chase.com']);
    expect(res.exact).toEqual(['exact.example.org']);
  });
});

describe('validateDataset', () => {
  const baseDenylist: DenylistConfig = {
    domains: [
      { domain: 'cloudfront.net', reason: 'Shared CDN', policy: 'block' },
      { domain: 'google.com', reason: 'Multi-tenant tech giant', policy: 'exact-only' },
      { domain: 'okta.com', reason: 'Shared IdP', policy: 'exact-only' },
    ],
  };
  const baseBundles: BundlesConfig = {
    exclusive_groups: [{ name: 'banking', categories: ['bank-us', 'bank-hk'] }],
    bundles: {
      'bank-us': { description: 'US banks', include_categories: ['bank-us'] },
    },
  };

  it('flags denylist matches, redundant subdomains, invalid domains, and exclusive conflicts', () => {
    const entities: EntitySource[] = [
      {
        id: 'testbank',
        name: 'Test Bank',
        category: 'bank-us',
        region: 'US',
        filePath: '/repo/source/bank-us/testbank.yaml',
        domains: [
          { domain: 'd111.cloudfront.net', type: 'suffix' },
          { domain: 'testbank.com', type: 'suffix' },
          { domain: 'api.testbank.com', type: 'suffix' },
          { domain: 'INVALID_DOMAIN', type: 'suffix' },
          { domain: 'shared.example.com', type: 'suffix' },
        ],
      },
      {
        id: 'hkbank',
        name: 'HK Bank',
        category: 'bank-hk',
        region: 'HK',
        filePath: '/repo/source/bank-hk/hkbank.yaml',
        domains: [{ domain: 'shared.example.com', type: 'suffix' }],
      },
    ];

    const issues = validateDataset(entities, baseBundles, baseDenylist);
    const codes = issues.map((i) => i.code);

    expect(codes).toContain('DENYLIST_MATCH');
    expect(codes).toContain('REDUNDANT_SUBDOMAIN');
    expect(codes).toContain('INVALID_DOMAIN');
    expect(codes).toContain('EXCLUSIVE_GROUP_CONFLICT');
  });

  it('enforces two-tier denylist policies (block vs exact-only)', () => {
    const allowedEntity: EntitySource = {
      id: 'allowed',
      name: 'Allowed Bank',
      category: 'bank-us',
      region: 'US',
      filePath: '/repo/source/bank-us/allowed.yaml',
      domains: [
        { domain: 'pay.google.com', type: 'exact' },
        { domain: 'chase.okta.com', type: 'exact' },
      ],
    };
    expect(validateDataset([allowedEntity], baseBundles, baseDenylist)).toEqual([]);

    const rejectedEntity: EntitySource = {
      id: 'rejected',
      name: 'Rejected Bank',
      category: 'bank-us',
      region: 'US',
      filePath: '/repo/source/bank-us/rejected.yaml',
      domains: [
        { domain: 'pay.google.com', type: 'suffix' },
        { domain: 'google.com', type: 'exact' },
        { domain: 'd123.cloudfront.net', type: 'exact' },
      ],
    };
    const issues = validateDataset([rejectedEntity], baseBundles, baseDenylist);
    expect(issues.filter((i) => i.code === 'DENYLIST_MATCH')).toHaveLength(1);
    expect(issues.filter((i) => i.code === 'DENYLIST_EXACT_ONLY')).toHaveLength(2);
  });

  it('rejects PSL public suffixes like co.uk and com.hk', () => {
    const entity: EntitySource = {
      id: 'psltest',
      name: 'PSL Test',
      category: 'bank-us',
      region: 'US',
      filePath: '/repo/source/bank-us/psltest.yaml',
      domains: [
        { domain: 'co.uk', type: 'suffix' },
        { domain: 'com.hk', type: 'suffix' },
      ],
    };

    const issues = validateDataset([entity], baseBundles, baseDenylist);
    const pslIssues = issues.filter((i) => i.code === 'PUBLIC_SUFFIX_NOT_ALLOWED');
    expect(pslIssues).toHaveLength(2);
  });

  it('validates domain metadata (role, confidence, verified_at)', () => {
    const entity: EntitySource = {
      id: 'metatest',
      name: 'Meta Test',
      category: 'bank-us',
      region: 'US',
      filePath: '/repo/source/bank-us/metatest.yaml',
      domains: [
        {
          domain: 'valid.example.com',
          type: 'suffix',
          role: 'primary',
          confidence: 'high',
          verified_at: '2026-01-15',
        },
        {
          domain: 'badmeta.example.com',
          type: 'suffix',
          role: 'invalid-role' as never,
          confidence: 'super-high' as never,
          verified_at: '2026/01/15',
        },
      ],
    };

    const issues = validateDataset([entity], baseBundles, baseDenylist);
    const codes = issues.map((i) => i.code);
    expect(codes).toContain('INVALID_DOMAIN_ROLE');
    expect(codes).toContain('INVALID_CONFIDENCE_LEVEL');
    expect(codes).toContain('INVALID_VERIFIED_AT');
  });

  it('validates the repository dataset with zero issues', () => {
    const issues = validateWorkspace(ROOT_DIR);
    expect(issues).toEqual([]);
  });
});

describe('buildDataset', () => {
  it('generates all formats and excludes crypto from finance-fiat-all', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fin-rules-test-'));
    try {
      const summary = buildDataset(ROOT_DIR, tmpDir);
      expect(summary.entityCount).toBeGreaterThan(20);
      expect(summary.bundleCount).toBeGreaterThanOrEqual(8);

      const fiatPlain = fs.readFileSync(
        path.join(tmpDir, 'plain', 'bundles', 'finance-fiat-all.txt'),
        'utf8',
      );
      expect(fiatPlain).toContain('bankofamerica.com');
      expect(fiatPlain).toContain('plaid.com');
      expect(fiatPlain).toContain('hsbc.com.hk');
      expect(fiatPlain).not.toContain('binance.com');
      expect(fiatPlain).not.toContain('coinbase.com');

      const singBox = JSON.parse(
        fs.readFileSync(path.join(tmpDir, 'formats', 'sing-box', 'bundles', 'finance-us.json'), 'utf8'),
      );
      expect(singBox.version).toBe(2);
      expect(singBox.rules[0].domain_suffix).toContain('chase.com');

      const index = JSON.parse(fs.readFileSync(path.join(tmpDir, 'metadata', 'index.json'), 'utf8'));
      expect(index.entity_count).toBe(summary.entityCount);
      expect(index.bundle_count).toBe(summary.bundleCount);

      const indexHtml = fs.readFileSync(path.join(tmpDir, 'index.html'), 'utf8');
      expect(indexHtml).toContain('id="dataset-index"');
      expect(indexHtml).toContain('finance-us');
      expect(fs.existsSync(path.join(tmpDir, '.nojekyll'))).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('maintenance parsing helpers & diff guardrail', () => {
  it('parseV2flyDlc preserves exact vs suffix and extracts includes', () => {
    const raw = `
# Comment line
include:other-list
paypal.com
full:api.paypal.com # inline comment
domain:paypalobjects.com @cn
regexp:^foo.*$
keyword:paypal
`;
    const parsed = parseV2flyDlc(raw);
    expect(parsed.includes).toEqual(['other-list']);
    expect(parsed.entries).toEqual([
      { domain: 'api.paypal.com', type: 'exact' },
      { domain: 'paypal.com', type: 'suffix' },
      { domain: 'paypalobjects.com', type: 'suffix' },
    ]);
  });

  it('parseClassicalList extracts DOMAIN and DOMAIN-SUFFIX and ignores IP-CIDR/USER-AGENT', () => {
    const raw = `
# Classical rules
DOMAIN,pay.google.com
DOMAIN-SUFFIX,stripe.com,no-resolve
IP-CIDR,1.2.3.4/32,no-resolve
USER-AGENT,PayPal*
`;
    expect(parseClassicalList(raw)).toEqual([
      { domain: 'pay.google.com', type: 'exact' },
      { domain: 'stripe.com', type: 'suffix' },
    ]);
  });

  it('parseCspHeader extracts hostnames from supported directives', () => {
    const header =
      "default-src 'self'; connect-src 'self' https://api.stripe.com wss://ws.plaid.com:443/v1; script-src 'unsafe-inline' *.js.stripe.com data:; img-src https://cdn.chase.com/assets; frame-src https://3ds.visa.com; form-action https://checkout.paypal.com";
    expect(parseCspHeader(header)).toEqual([
      'api.stripe.com',
      'cdn.chase.com',
      'checkout.paypal.com',
      'js.stripe.com',
      '3ds.visa.com',
      'ws.plaid.com',
    ].sort());
  });

  it('parseSpfRecord extracts include and redirect domains', () => {
    const txt = 'v=spf1 include:_spf.stripe.com include:mail.zendesk.com redirect=spf.chase.com ~all';
    expect(parseSpfRecord(txt)).toEqual(['mail.zendesk.com', 'spf.chase.com']);
  });

  it('checkDiffGuardrail passes small drops and fails >5% total or >10% bundle drops', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fin-rules-diff-'));
    try {
      const baselinePath = path.join(tmpDir, 'baseline.json');
      const okCurrentPath = path.join(tmpDir, 'ok.json');
      const badCurrentPath = path.join(tmpDir, 'bad.json');

      fs.writeFileSync(
        baselinePath,
        JSON.stringify({
          entities: [{ id: 'a', domain_count: 100 }],
          bundles: [{ id: 'bank-us', domain_count: 100 }],
        }),
      );
      fs.writeFileSync(
        okCurrentPath,
        JSON.stringify({
          entities: [{ id: 'a', domain_count: 96 }],
          bundles: [{ id: 'bank-us', domain_count: 92 }],
        }),
      );
      fs.writeFileSync(
        badCurrentPath,
        JSON.stringify({
          entities: [{ id: 'a', domain_count: 90 }],
          bundles: [{ id: 'bank-us', domain_count: 85 }],
        }),
      );

      const okRes = checkDiffGuardrail(baselinePath, okCurrentPath);
      expect(okRes.ok).toBe(true);
      expect(okRes.violations).toEqual([]);

      const badRes = checkDiffGuardrail(baselinePath, badCurrentPath);
      expect(badRes.ok).toBe(false);
      expect(badRes.violations).toHaveLength(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
