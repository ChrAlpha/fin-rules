import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildDataset } from '../src/build.js';
import { parseV2flyDlc } from '../src/maintenance.js';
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
    domains: [{ domain: 'cloudfront.net', reason: 'Shared CDN' }],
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
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('parseV2flyDlc', () => {
  it('extracts valid domains and ignores directives and comments', () => {
    const raw = `
# Comment line
include:other-list
paypal.com
full:api.paypal.com # inline comment
domain:paypalobjects.com @cn
regexp:^foo.*$
keyword:paypal
`;
    expect(parseV2flyDlc(raw)).toEqual(['api.paypal.com', 'paypal.com', 'paypalobjects.com']);
  });
});
