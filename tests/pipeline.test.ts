import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildDataset } from '../src/build.js';
import { renderIndexHtml, type DatasetIndex } from '../src/pages.js';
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
        coverage: 'stub',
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
        coverage: 'stub',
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
      coverage: 'stub',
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
      coverage: 'stub',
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
      coverage: 'stub',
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
      coverage: 'partial',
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

  it('validates entity coverage, audited_at, verified metadata requirements, and bundle min_coverage', () => {
    const validVerified: EntitySource = {
      id: 'verifiedbank',
      name: 'Verified Bank',
      category: 'bank-us',
      region: 'US',
      coverage: 'verified',
      audited_at: '2026-04-01',
      audit_note: 'CSP and login redirect audited',
      filePath: '/repo/source/bank-us/verifiedbank.yaml',
      domains: [
        {
          domain: 'verifiedbank.com',
          type: 'suffix',
          role: 'primary',
          provenance: { method: 'official-docs', ref: 'https://verifiedbank.com' },
        },
      ],
    };
    expect(validateDataset([validVerified], baseBundles, baseDenylist)).toEqual([]);

    const invalidEntities: EntitySource[] = [
      {
        id: 'missingcov',
        name: 'Missing Coverage',
        category: 'bank-us',
        region: 'US',
        filePath: '/repo/source/bank-us/missingcov.yaml',
        domains: [{ domain: 'missingcov.com', type: 'suffix' }],
      },
      {
        id: 'badcov',
        name: 'Bad Coverage',
        category: 'bank-us',
        region: 'US',
        coverage: 'gold' as never,
        audited_at: '2026/04/01',
        filePath: '/repo/source/bank-us/badcov.yaml',
        domains: [{ domain: 'badcov.com', type: 'suffix' }],
      },
      {
        id: 'incompleteverified',
        name: 'Incomplete Verified',
        category: 'bank-us',
        region: 'US',
        coverage: 'verified',
        filePath: '/repo/source/bank-us/incompleteverified.yaml',
        domains: [{ domain: 'incompleteverified.com', type: 'suffix' }],
      },
    ];

    const badBundles: BundlesConfig = {
      exclusive_groups: [],
      bundles: {
        'bank-us': {
          description: 'US banks',
          include_categories: ['bank-us'],
          min_coverage: 'platinum' as never,
        },
      },
    };

    const issues = validateDataset(invalidEntities, badBundles, baseDenylist);
    const codes = issues.map((i) => i.code);
    expect(codes).toContain('MISSING_COVERAGE');
    expect(codes).toContain('INVALID_COVERAGE');
    expect(codes).toContain('INVALID_AUDITED_AT');
    expect(codes).toContain('VERIFIED_MISSING_AUDITED_AT');
    expect(codes).toContain('VERIFIED_DOMAIN_MISSING_METADATA');
    expect(codes).toContain('INVALID_BUNDLE_MIN_COVERAGE');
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

  it('filters bundles by min_coverage, emits valid empty bundles, and exposes coverage metadata', () => {
    const tmpWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'fin-rules-cov-ws-'));
    const tmpOut = path.join(tmpWorkspace, 'dist');
    try {
      fs.mkdirSync(path.join(tmpWorkspace, 'config'), { recursive: true });
      fs.mkdirSync(path.join(tmpWorkspace, 'source', 'bank-us'), { recursive: true });
      fs.mkdirSync(path.join(tmpWorkspace, 'source', 'bank-hk'), { recursive: true });

      fs.writeFileSync(
        path.join(tmpWorkspace, 'config', 'denylist.yaml'),
        'domains: []\n',
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmpWorkspace, 'config', 'bundles.yaml'),
        `exclusive_groups: []
bundles:
  us-all:
    description: All US banks
    include_categories: [bank-us]
  us-partial:
    description: Partial+ US banks
    min_coverage: partial
    include_categories: [bank-us]
  us-verified:
    description: Verified US banks
    min_coverage: verified
    include_categories: [bank-us]
  hk-verified:
    description: Verified HK banks (empty)
    min_coverage: verified
    include_categories: [bank-hk]
`,
        'utf8',
      );

      fs.writeFileSync(
        path.join(tmpWorkspace, 'source', 'bank-us', 'alpha.yaml'),
        `id: alpha
name: Alpha Bank
category: bank-us
region: US
coverage: verified
audited_at: "2026-04-01"
audit_note: Audited CSP and login
domains:
  - domain: alphabank.com
    type: suffix
    role: primary
    provenance:
      method: official-docs
      ref: https://alphabank.com
`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmpWorkspace, 'source', 'bank-us', 'beta.yaml'),
        `id: beta
name: Beta Bank
category: bank-us
region: US
coverage: partial
domains:
  - domain: betabank.com
    type: suffix
`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmpWorkspace, 'source', 'bank-us', 'gamma.yaml'),
        `id: gamma
name: Gamma Bank
category: bank-us
region: US
coverage: stub
domains:
  - domain: gammabank.com
    type: suffix
`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmpWorkspace, 'source', 'bank-hk', 'delta.yaml'),
        `id: delta
name: Delta HK Bank
category: bank-hk
region: HK
coverage: stub
domains:
  - domain: deltahk.com
    type: suffix
`,
        'utf8',
      );

      buildDataset(tmpWorkspace, tmpOut);

      expect(fs.readFileSync(path.join(tmpOut, 'plain', 'bundles', 'us-all.txt'), 'utf8')).toBe(
        'alphabank.com\nbetabank.com\ngammabank.com\n',
      );
      expect(fs.readFileSync(path.join(tmpOut, 'plain', 'bundles', 'us-partial.txt'), 'utf8')).toBe(
        'alphabank.com\nbetabank.com\n',
      );
      expect(fs.readFileSync(path.join(tmpOut, 'plain', 'bundles', 'us-verified.txt'), 'utf8')).toBe(
        'alphabank.com\n',
      );

      // Empty verified bundle emits valid empty files across all 5 formats
      expect(fs.readFileSync(path.join(tmpOut, 'plain', 'bundles', 'hk-verified.txt'), 'utf8')).toBe('');
      expect(
        fs.readFileSync(path.join(tmpOut, 'formats', 'domainset', 'bundles', 'hk-verified.txt'), 'utf8'),
      ).toBe('');
      expect(
        fs.readFileSync(path.join(tmpOut, 'formats', 'classical', 'bundles', 'hk-verified.list'), 'utf8'),
      ).toBe('');
      expect(
        fs.readFileSync(path.join(tmpOut, 'formats', 'mihomo', 'bundles', 'hk-verified.yaml'), 'utf8'),
      ).toBe('payload: []\n');
      expect(
        JSON.parse(
          fs.readFileSync(path.join(tmpOut, 'formats', 'sing-box', 'bundles', 'hk-verified.json'), 'utf8'),
        ),
      ).toEqual({ version: 2, rules: [] });

      const index = JSON.parse(
        fs.readFileSync(path.join(tmpOut, 'metadata', 'index.json'), 'utf8'),
      ) as DatasetIndex;
      expect(index.coverage_summary).toEqual({ verified: 1, partial: 1, stub: 2 });

      const alphaMeta = index.entities.find((e) => e.id === 'alpha');
      expect(alphaMeta?.coverage).toBe('verified');
      expect(alphaMeta?.audited_at).toBe('2026-04-01');
      expect(alphaMeta?.audit_note).toBe('Audited CSP and login');

      const usVerifiedBundle = index.bundles.find((b) => b.id === 'us-verified');
      expect(usVerifiedBundle?.min_coverage).toBe('verified');
      expect(usVerifiedBundle?.coverage_summary).toEqual({ verified: 1, partial: 0, stub: 0 });

      const hkVerifiedBundle = index.bundles.find((b) => b.id === 'hk-verified');
      expect(hkVerifiedBundle?.domain_count).toBe(0);
      expect(hkVerifiedBundle?.coverage_summary).toEqual({ verified: 0, partial: 0, stub: 0 });

      const html = renderIndexHtml(index);
      expect(html).toContain('Coverage notice:');
      expect(html).toContain('IP splitting');
      expect(html).toContain('badge-verified');
    } finally {
      fs.rmSync(tmpWorkspace, { recursive: true, force: true });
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
