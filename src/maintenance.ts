import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import { parse as parseDomain } from 'tldts';
import { loadDenylist, loadEntities, loadUpstreams } from './loader.js';
import { DomainSuffixTrie } from './trie.js';
import { isValidDomain } from './validate.js';
import type {
  DenylistConfig,
  DomainMatchType,
  DomainRole,
  EntitySource,
  UpstreamEntry,
} from './types.js';

const MARKETING_PREFIXES = ['blog.', 'careers.', 'ir.', 'press.', 'news.', 'jobs.'];
const TRANSIENT_DNS_CODES = new Set(['SERVFAIL', 'ETIMEOUT', 'TIMEOUT', 'ECONNREFUSED', 'TRY_AGAIN']);
const HARD_NXDOMAIN_CODES = new Set(['ENOTFOUND', 'NXDOMAIN']);
const CSP_DIRECTIVE_ROLES: Record<string, DomainRole> = {
  'connect-src': 'api',
  'script-src': 'static',
  'img-src': 'static',
  'font-src': 'static',
  'style-src': 'static',
  'default-src': 'static',
  'form-action': 'auth',
  'frame-src': 'auth',
};
const ROLE_PRIORITY: Record<DomainRole, number> = {
  auth: 4,
  '3ds': 4,
  kyc: 4,
  api: 3,
  primary: 2,
  static: 1,
  legacy: 0,
  shortlink: 0,
};
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const OIDC_ENDPOINT_FIELDS = ['issuer', 'authorization_endpoint', 'token_endpoint'] as const;

export interface ParsedDomainEntry {
  domain: string;
  type: DomainMatchType;
}

export interface V2flyDlcParseResult {
  entries: ParsedDomainEntry[];
  includes: string[];
}

export interface UpstreamCandidate {
  domain: string;
  type: DomainMatchType;
  isMarketing: boolean;
}

export interface UpstreamDiffResult {
  entity: string;
  provider: string;
  url: string;
  candidates: UpstreamCandidate[];
  error?: string;
}

export interface DnsCheckFailure {
  domain: string;
  entity: string;
  code: string;
  transient: boolean;
  consecutiveNxdomain: number;
  dead: boolean;
}

export interface DnsLivenessOptions {
  concurrency?: number;
  statePath?: string;
}

interface DnsStateEntry {
  consecutiveNxdomain: number;
  lastChecked: string;
}

export interface PassiveSignal {
  domain: string;
  suggestedRole: DomainRole;
  signal: string;
}

export interface PassiveCandidate {
  domain: string;
  apex: string;
  suggestedRole: DomainRole;
  signals: string[];
}

export interface PassiveDiscoveryResult {
  entity: string;
  queriedDomains: string[];
  candidates: PassiveCandidate[];
  wafBlocked: string[];
  errors: string[];
}

export interface PassiveDiscoveryOptions {
  shardIndex?: number;
  shardTotal?: number;
  concurrency?: number;
  timeoutMs?: number;
  category?: string;
  entity?: string;
}

export interface CtDiscoveryResult {
  entity: string;
  queriedDomain: string;
  candidates: string[];
  error?: string;
}

export interface CtDiscoveryOptions {
  shardIndex?: number;
  shardTotal?: number;
  delayMs?: number;
  timeoutMs?: number;
}

export interface DiffGuardrailResult {
  ok: boolean;
  baselineTotal: number;
  currentTotal: number;
  totalDropPct: number;
  violations: string[];
}

interface BuildIndexFile {
  entity_count?: number;
  bundle_count?: number;
  bundles?: Array<{ id: string; domain_count: number }>;
  entities?: Array<{ id: string; domain_count: number }>;
}

export function isMarketingSubdomain(domain: string): boolean {
  const lower = domain.toLowerCase();
  return MARKETING_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function createDenylistChecker(denylist: DenylistConfig): (domain: string, type: DomainMatchType) => boolean {
  const blockTrie = new DomainSuffixTrie();
  const exactOnlyTrie = new DomainSuffixTrie();
  const exactOnlyRoots = new Set<string>();

  for (const item of denylist.domains) {
    const domain = item.domain.toLowerCase();
    if (!isValidDomain(domain)) continue;
    if (item.policy === 'exact-only') {
      exactOnlyTrie.insert(domain);
      exactOnlyRoots.add(domain);
    } else {
      blockTrie.insert(domain);
    }
  }

  return (domain: string, type: DomainMatchType): boolean => {
    const lower = domain.toLowerCase();
    if (blockTrie.findCoveringSuffix(lower)) {
      return true;
    }
    if (type === 'suffix') {
      return Boolean(exactOnlyTrie.findCoveringSuffix(lower));
    }
    return exactOnlyRoots.has(lower);
  };
}

function createGlobalDatasetChecker(
  entities: EntitySource[],
): (domain: string, type: DomainMatchType) => boolean {
  const suffixTrie = new DomainSuffixTrie();
  const exactSet = new Set<string>();

  for (const entity of entities) {
    for (const entry of entity.domains) {
      const lower = entry.domain.toLowerCase();
      if (entry.type === 'suffix') {
        suffixTrie.insert(lower);
      } else {
        exactSet.add(lower);
      }
    }
  }

  return (domain: string, type: DomainMatchType): boolean => {
    const lower = domain.toLowerCase();
    if (suffixTrie.findCoveringSuffix(lower)) {
      return true;
    }
    return type === 'exact' && exactSet.has(lower);
  };
}

function deduplicateParsedEntries(entries: ParsedDomainEntry[]): ParsedDomainEntry[] {
  const byDomain = new Map<string, DomainMatchType>();
  for (const entry of entries) {
    const domain = entry.domain.toLowerCase();
    const existing = byDomain.get(domain);
    if (!existing || (existing === 'exact' && entry.type === 'suffix')) {
      byDomain.set(domain, entry.type);
    }
  }
  return Array.from(byDomain.entries())
    .map(([domain, type]) => ({ domain, type }))
    .sort((a, b) => a.domain.localeCompare(b.domain));
}

export function parseV2flyDlc(content: string): V2flyDlcParseResult {
  const entries: ParsedDomainEntry[] = [];
  const includes = new Set<string>();

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('regexp:') || line.startsWith('keyword:')) {
      continue;
    }
    const token = line.split(/\s+/)[0];
    if (token.startsWith('include:')) {
      const name = token.slice('include:'.length).trim();
      if (name) includes.add(name);
      continue;
    }
    let type: DomainMatchType = 'suffix';
    let cleaned = token;
    if (token.startsWith('full:')) {
      type = 'exact';
      cleaned = token.slice('full:'.length);
    } else if (token.startsWith('domain:')) {
      cleaned = token.slice('domain:'.length);
    }
    cleaned = cleaned.toLowerCase();
    if (isValidDomain(cleaned)) {
      entries.push({ domain: cleaned, type });
    }
  }

  return {
    entries: deduplicateParsedEntries(entries),
    includes: Array.from(includes).sort(),
  };
}

export function parseClassicalList(content: string): ParsedDomainEntry[] {
  const entries: ParsedDomainEntry[] = [];

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].split('//')[0].split(';')[0].trim();
    if (!line) continue;

    const parts = line.split(',').map((p) => p.trim());
    if (parts.length < 2) continue;

    const ruleType = parts[0].toUpperCase();
    const value = parts[1].toLowerCase();

    if (ruleType === 'DOMAIN' && isValidDomain(value)) {
      entries.push({ domain: value, type: 'exact' });
    } else if (ruleType === 'DOMAIN-SUFFIX' && isValidDomain(value)) {
      entries.push({ domain: value, type: 'suffix' });
    }
  }

  return deduplicateParsedEntries(entries);
}

export function parsePlainDomainList(content: string): ParsedDomainEntry[] {
  const entries: ParsedDomainEntry[] = [];

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim().toLowerCase();
    if (!line) continue;
    const cleaned = line.replace(/^\+?\./, '');
    if (isValidDomain(cleaned)) {
      entries.push({ domain: cleaned, type: 'suffix' });
    }
  }

  return deduplicateParsedEntries(entries);
}

export function parseVendorJson(content: string): ParsedDomainEntry[] {
  const entries: ParsedDomainEntry[] = [];
  const parsed: unknown = JSON.parse(content);

  function walk(node: unknown): void {
    if (typeof node === 'string') {
      const cleaned = node.trim().toLowerCase().replace(/^\*\./, '');
      if (isValidDomain(cleaned)) {
        entries.push({ domain: cleaned, type: 'suffix' });
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (node && typeof node === 'object') {
      for (const value of Object.values(node as Record<string, unknown>)) {
        walk(value);
      }
    }
  }

  walk(parsed);
  return deduplicateParsedEntries(entries);
}

function extractHostnameFromUrl(rawUrl: string): string | undefined {
  const trimmed = rawUrl.trim();
  if (!trimmed) return undefined;
  let normalized = trimmed;
  if (normalized.startsWith('//')) {
    normalized = `https:${normalized}`;
  } else if (!/^https?:\/\//i.test(normalized)) {
    return undefined;
  }
  try {
    const host = new URL(normalized).hostname.toLowerCase();
    return isValidDomain(host) ? host : undefined;
  } catch {
    return undefined;
  }
}

export function parseCspDirectives(header: string): PassiveSignal[] {
  const signals: PassiveSignal[] = [];

  for (const directive of header.split(';')) {
    const tokens = directive.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2) continue;

    const name = tokens[0].toLowerCase();
    const suggestedRole = CSP_DIRECTIVE_ROLES[name];
    if (!suggestedRole) continue;

    for (const rawToken of tokens.slice(1)) {
      const token = rawToken.trim().toLowerCase();
      if (!token || token.startsWith("'") || token === '*' || token.endsWith(':')) {
        continue;
      }

      let candidate = token;
      const schemeIdx = candidate.indexOf('://');
      if (schemeIdx !== -1) {
        candidate = candidate.slice(schemeIdx + 3);
      }
      candidate = candidate.split('/')[0].split(':')[0].replace(/^\*\./, '');

      if (isValidDomain(candidate)) {
        signals.push({
          domain: candidate,
          suggestedRole,
          signal: `csp:${name}`,
        });
      }
    }
  }

  return signals;
}

export function parseCspHeader(header: string): string[] {
  const hostnames = new Set<string>(parseCspDirectives(header).map((s) => s.domain));
  return Array.from(hostnames).sort();
}

export function extractHtmlAssetHosts(html: string): PassiveSignal[] {
  const signals: PassiveSignal[] = [];
  const patterns: Array<{ regex: RegExp; role: DomainRole; signal: string }> = [
    { regex: /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi, role: 'static', signal: 'html:script' },
    { regex: /<link\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi, role: 'static', signal: 'html:link' },
    { regex: /<form\b[^>]*\baction\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi, role: 'auth', signal: 'html:form' },
  ];

  for (const { regex, role, signal } of patterns) {
    for (const match of html.matchAll(regex)) {
      const url = match[1] ?? match[2] ?? match[3];
      if (!url) continue;
      const host = extractHostnameFromUrl(url);
      if (host) {
        signals.push({ domain: host, suggestedRole: role, signal });
      }
    }
  }

  return signals;
}

export function extractOidcHosts(payload: unknown): PassiveSignal[] {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return [];
  }

  const record = payload as Record<string, unknown>;
  const signals: PassiveSignal[] = [];

  for (const field of OIDC_ENDPOINT_FIELDS) {
    const val = record[field];
    if (typeof val !== 'string') continue;
    const host = extractHostnameFromUrl(val);
    if (host) {
      signals.push({
        domain: host,
        suggestedRole: 'auth',
        signal: `oidc:${field}`,
      });
    }
  }

  return signals;
}

export async function probeAuthRedirects(
  startUrl: string,
  options: { maxRedirects?: number; timeoutMs?: number; fetchFn?: typeof fetch } = {},
): Promise<{ signals: PassiveSignal[]; wafBlocked: boolean; error?: string }> {
  const maxRedirects = options.maxRedirects ?? 5;
  const timeoutMs = options.timeoutMs ?? 5000;
  const fetchFn = options.fetchFn ?? fetch;
  const signals: PassiveSignal[] = [];

  let currentUrl = startUrl;
  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const res = await fetchFn(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });

      const currentHost = extractHostnameFromUrl(currentUrl);
      if (currentHost && hop > 0) {
        signals.push({
          domain: currentHost,
          suggestedRole: 'auth',
          signal: 'auth-redirect',
        });
      }

      if (res.status === 403 || res.status === 429) {
        return { signals, wafBlocked: true };
      }

      if (!REDIRECT_STATUSES.has(res.status)) {
        return { signals, wafBlocked: false };
      }

      const location = res.headers.get('location');
      if (!location) {
        return { signals, wafBlocked: false };
      }

      const nextUrl = new URL(location, currentUrl).toString();
      const nextHost = extractHostnameFromUrl(nextUrl);
      if (nextHost) {
        signals.push({
          domain: nextHost,
          suggestedRole: 'auth',
          signal: 'auth-redirect',
        });
      }
      currentUrl = nextUrl;
    }
    return { signals, wafBlocked: false };
  } catch (err) {
    return {
      signals,
      wafBlocked: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function filterPassiveCandidates(
  signals: PassiveSignal[],
  entity: EntitySource,
  denylist: DenylistConfig,
): PassiveCandidate[] {
  const isDenied = createDenylistChecker(denylist);
  const entitySuffixTrie = new DomainSuffixTrie();
  const entityExactSet = new Set<string>();

  for (const entry of entity.domains) {
    const lower = entry.domain.toLowerCase();
    if (entry.type === 'suffix') {
      entitySuffixTrie.insert(lower);
    } else {
      entityExactSet.add(lower);
    }
  }

  const byDomain = new Map<string, { apex: string; suggestedRole: DomainRole; signals: Set<string> }>();

  for (const item of signals) {
    const domain = item.domain.toLowerCase();
    if (!isValidDomain(domain)) continue;
    if (entitySuffixTrie.findCoveringSuffix(domain) || entityExactSet.has(domain)) continue;
    if (isDenied(domain, 'exact')) continue;

    const apex = normalizeToRegistrableDomain(domain) ?? domain;
    const existing = byDomain.get(domain);
    if (!existing) {
      byDomain.set(domain, {
        apex,
        suggestedRole: item.suggestedRole,
        signals: new Set([item.signal]),
      });
    } else {
      existing.signals.add(item.signal);
      if (ROLE_PRIORITY[item.suggestedRole] > ROLE_PRIORITY[existing.suggestedRole]) {
        existing.suggestedRole = item.suggestedRole;
      }
    }
  }

  return Array.from(byDomain.entries())
    .map(([domain, info]) => ({
      domain,
      apex: info.apex,
      suggestedRole: info.suggestedRole,
      signals: Array.from(info.signals).sort(),
    }))
    .sort((a, b) => a.domain.localeCompare(b.domain));
}

export function parseSpfRecord(txt: string): string[] {
  const domains = new Set<string>();
  const tokens = txt.split(/\s+/).filter(Boolean);

  for (const token of tokens) {
    const lower = token.toLowerCase();
    let candidate: string | undefined;
    if (lower.startsWith('include:')) {
      candidate = lower.slice('include:'.length);
    } else if (lower.startsWith('redirect=')) {
      candidate = lower.slice('redirect='.length);
    }
    if (candidate && isValidDomain(candidate)) {
      domains.add(candidate);
    }
  }

  return Array.from(domains).sort();
}

function normalizeToRegistrableDomain(hostname: string): string | undefined {
  const parsed = parseDomain(hostname.toLowerCase());
  if (parsed.domain && isValidDomain(parsed.domain)) {
    return parsed.domain;
  }
  return undefined;
}

async function fetchText(url: string, timeoutMs = 10000): Promise<string> {
  const response = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ${response.statusText}`);
  }
  return response.text();
}

async function fetchV2flyWithIncludes(
  url: string,
  followIncludes: boolean,
  maxDepth = 2,
  visited = new Set<string>(),
  depth = 0,
): Promise<ParsedDomainEntry[]> {
  if (visited.has(url)) {
    return [];
  }
  visited.add(url);

  const text = await fetchText(url);
  const parsed = parseV2flyDlc(text);
  const allEntries = [...parsed.entries];

  if (followIncludes && depth < maxDepth) {
    for (const includeName of parsed.includes) {
      const includeUrl = new URL(includeName, url).toString();
      if (visited.has(includeUrl)) continue;
      try {
        const nested = await fetchV2flyWithIncludes(
          includeUrl,
          followIncludes,
          maxDepth,
          visited,
          depth + 1,
        );
        allEntries.push(...nested);
      } catch {
        // Ignore missing/unreachable included sub-lists
      }
    }
  }

  return deduplicateParsedEntries(allEntries);
}

async function fetchUpstreamEntries(upstream: UpstreamEntry): Promise<ParsedDomainEntry[]> {
  switch (upstream.provider) {
    case 'v2fly-dlc':
      return fetchV2flyWithIncludes(upstream.url, upstream.followIncludes !== false, 2);
    case 'classical-list':
      return parseClassicalList(await fetchText(upstream.url));
    case 'plain-domain':
      return parsePlainDomainList(await fetchText(upstream.url));
    case 'vendor-json':
      return parseVendorJson(await fetchText(upstream.url));
    default:
      throw new Error(`Unsupported upstream provider "${String(upstream.provider)}"`);
  }
}

function matchesAllowTlds(domain: string, allowTlds?: string[]): boolean {
  if (!allowTlds || allowTlds.length === 0) return true;
  const allowed = new Set(allowTlds.map((t) => t.toLowerCase().replace(/^\./, '')));
  const parsed = parseDomain(domain);
  const suffix = parsed.publicSuffix?.toLowerCase();
  const lastLabel = domain.split('.').pop()?.toLowerCase();
  return (suffix !== undefined && allowed.has(suffix)) || (lastLabel !== undefined && allowed.has(lastLabel));
}

function matchesExcludePatterns(domain: string, excludePatterns?: string[]): boolean {
  if (!excludePatterns || excludePatterns.length === 0) return false;
  return excludePatterns.some((pattern) => new RegExp(pattern, 'i').test(domain));
}

export async function checkUpstreams(rootDir: string): Promise<UpstreamDiffResult[]> {
  const entities = loadEntities(rootDir);
  const denylist = loadDenylist(rootDir);
  const { upstreams } = loadUpstreams(rootDir);

  const isDenied = createDenylistChecker(denylist);
  const isCoveredGlobally = createGlobalDatasetChecker(entities);
  const entityMap = new Map(entities.map((e) => [`${e.category}/${e.id}`, e]));
  const results: UpstreamDiffResult[] = [];

  for (const upstream of upstreams) {
    if (!entityMap.has(upstream.entity)) {
      results.push({
        entity: upstream.entity,
        provider: upstream.provider,
        url: upstream.url,
        candidates: [],
        error: `Local entity "${upstream.entity}" not found`,
      });
      continue;
    }

    try {
      const parsedEntries = await fetchUpstreamEntries(upstream);
      const candidates: UpstreamCandidate[] = parsedEntries
        .filter((entry) => !isDenied(entry.domain, entry.type))
        .filter((entry) => !isCoveredGlobally(entry.domain, entry.type))
        .filter((entry) => matchesAllowTlds(entry.domain, upstream.allowTlds))
        .filter((entry) => !matchesExcludePatterns(entry.domain, upstream.excludePatterns))
        .map((entry) => ({
          domain: entry.domain,
          type: entry.type,
          isMarketing: isMarketingSubdomain(entry.domain),
        }));

      results.push({
        entity: upstream.entity,
        provider: upstream.provider,
        url: upstream.url,
        candidates,
      });
    } catch (err) {
      results.push({
        entity: upstream.entity,
        provider: upstream.provider,
        url: upstream.url,
        candidates: [],
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}

async function resolveDomainStatus(
  domain: string,
): Promise<{ alive: boolean; code?: string; transient: boolean; nxdomain: boolean }> {
  const probes: Array<() => Promise<unknown>> = [
    () => dns.resolveNs(domain),
    () => dns.resolve4(domain),
    () => dns.resolve6(domain),
    () => dns.resolveSoa(domain),
  ];

  const codes: string[] = [];
  for (const probe of probes) {
    try {
      await probe();
      return { alive: true, transient: false, nxdomain: false };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
      codes.push(code);
    }
  }

  const hasTransient = codes.some((c) => TRANSIENT_DNS_CODES.has(c));
  const hasHardNxdomain = !hasTransient && codes.some((c) => HARD_NXDOMAIN_CODES.has(c));
  return {
    alive: false,
    code: codes[0] ?? 'UNKNOWN',
    transient: hasTransient,
    nxdomain: hasHardNxdomain,
  };
}

export async function checkDnsLiveness(
  rootDir: string,
  options: DnsLivenessOptions = {},
): Promise<DnsCheckFailure[]> {
  const concurrency = options.concurrency ?? 8;
  const entities = loadEntities(rootDir);
  const tasks: Array<{ domain: string; entity: string }> = [];

  for (const entity of entities) {
    for (const entry of entity.domains) {
      tasks.push({ domain: entry.domain, entity: `${entity.category}/${entity.id}` });
    }
  }

  const state: Record<string, DnsStateEntry> = {};
  if (options.statePath && fs.existsSync(options.statePath)) {
    try {
      Object.assign(state, JSON.parse(fs.readFileSync(options.statePath, 'utf8')));
    } catch {
      // Start fresh if state file is unreadable
    }
  }

  const failures: DnsCheckFailure[] = [];
  const now = new Date().toISOString();
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < tasks.length) {
      const current = tasks[cursor++];
      const res = await resolveDomainStatus(current.domain);
      const prev = state[current.domain]?.consecutiveNxdomain ?? 0;

      if (res.alive) {
        delete state[current.domain];
        continue;
      }

      let consecutiveNxdomain = prev;
      if (res.nxdomain) {
        consecutiveNxdomain = prev + 1;
        state[current.domain] = { consecutiveNxdomain, lastChecked: now };
      } else if (res.transient) {
        state[current.domain] = { consecutiveNxdomain: prev, lastChecked: now };
      }

      failures.push({
        domain: current.domain,
        entity: current.entity,
        code: res.code ?? 'UNKNOWN',
        transient: res.transient,
        consecutiveNxdomain,
        dead: consecutiveNxdomain >= 3,
      });
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, () => worker()));

  if (options.statePath) {
    fs.mkdirSync(path.dirname(options.statePath), { recursive: true });
    fs.writeFileSync(options.statePath, JSON.stringify(state, null, 2) + '\n', 'utf8');
  }

  return failures.sort((a, b) => a.entity.localeCompare(b.entity) || a.domain.localeCompare(b.domain));
}

function selectShard<T>(items: T[], shardIndex?: number, shardTotal?: number): T[] {
  if (shardIndex === undefined || shardTotal === undefined || shardTotal <= 1) {
    return items;
  }
  return items.filter((_, idx) => idx % shardTotal === shardIndex);
}

function parseDmarcDomains(txt: string): string[] {
  const domains: string[] = [];
  const matches = txt.matchAll(/(?:rua|ruf)=([^;\s]+)/gi);
  for (const match of matches) {
    for (const uri of match[1].split(',')) {
      const cleaned = uri.trim().replace(/^mailto:/i, '');
      const atIdx = cleaned.lastIndexOf('@');
      if (atIdx !== -1) {
        const host = cleaned.slice(atIdx + 1).split('!')[0].toLowerCase();
        if (isValidDomain(host)) {
          domains.push(host);
        }
      }
    }
  }
  return domains;
}

export async function discoverPassive(
  rootDir: string,
  options: PassiveDiscoveryOptions = {},
): Promise<PassiveDiscoveryResult[]> {
  let entities = loadEntities(rootDir);
  const denylist = loadDenylist(rootDir);

  if (options.category) {
    entities = entities.filter((e) => e.category === options.category);
  }
  if (options.entity) {
    entities = entities.filter(
      (e) => e.id === options.entity || `${e.category}/${e.id}` === options.entity,
    );
  }

  const sharded = selectShard(entities, options.shardIndex, options.shardTotal);
  const concurrency = options.concurrency ?? 4;
  const timeoutMs = options.timeoutMs ?? 5000;
  const results: PassiveDiscoveryResult[] = [];
  let cursor = 0;

  async function inspectEntity(entity: EntitySource): Promise<PassiveDiscoveryResult> {
    const primaryDomains = entity.domains
      .filter((d) => d.type === 'suffix')
      .sort((a, b) => (a.role === 'primary' ? -1 : b.role === 'primary' ? 1 : 0))
      .slice(0, 3)
      .map((d) => d.domain);

    const signals: PassiveSignal[] = [];
    const wafBlockedSet = new Set<string>();
    const errors: string[] = [];

    for (const domain of primaryDomains) {
      // SPF TXT
      try {
        const txtRecords = await dns.resolveTxt(domain);
        for (const chunks of txtRecords) {
          const record = chunks.join('');
          if (record.toLowerCase().includes('v=spf1')) {
            for (const d of parseSpfRecord(record)) {
              signals.push({ domain: d, suggestedRole: 'static', signal: 'dns:spf' });
            }
          }
        }
      } catch {
        // Ignore missing TXT records
      }

      // DMARC TXT
      try {
        const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
        for (const chunks of dmarcRecords) {
          for (const d of parseDmarcDomains(chunks.join(''))) {
            signals.push({ domain: d, suggestedRole: 'static', signal: 'dns:dmarc' });
          }
        }
      } catch {
        // Ignore missing DMARC records
      }

      // CAA
      try {
        const caaRecords = await dns.resolveCaa(domain);
        for (const rec of caaRecords) {
          const val = rec.issue ?? rec.issuewild ?? rec.iodef;
          if (typeof val === 'string') {
            const host = val.split(';')[0].trim().replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
            if (isValidDomain(host)) {
              signals.push({ domain: host, suggestedRole: 'static', signal: 'dns:caa' });
            }
          }
        }
      } catch {
        // Ignore missing CAA records
      }

      // HTTP GET for CSP headers (enforced + report-only) and HTML external assets
      try {
        const res = await fetch(`https://${domain}`, {
          method: 'GET',
          redirect: 'follow',
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (res.status === 403 || res.status === 429) {
          wafBlockedSet.add(domain);
        } else {
          const cspEnforced = res.headers.get('content-security-policy');
          if (cspEnforced) {
            signals.push(...parseCspDirectives(cspEnforced));
          }
          const cspReportOnly = res.headers.get('content-security-policy-report-only');
          if (cspReportOnly) {
            signals.push(...parseCspDirectives(cspReportOnly));
          }

          const contentType = res.headers.get('content-type') ?? '';
          if (contentType.toLowerCase().includes('text/html') || contentType === '') {
            const html = await res.text();
            signals.push(...extractHtmlAssetHosts(html));
          }
        }
      } catch (err) {
        errors.push(`${domain}: ${err instanceof Error ? err.message : String(err)}`);
      }

      // Login/Auth redirect probes
      const authProbeUrls = [
        `https://${domain}/login`,
        `https://login.${domain}`,
        `https://auth.${domain}`,
      ];
      for (const probeUrl of authProbeUrls) {
        const probe = await probeAuthRedirects(probeUrl, { maxRedirects: 5, timeoutMs });
        signals.push(...probe.signals);
        if (probe.wafBlocked) {
          wafBlockedSet.add(domain);
        }
      }

      // OIDC well-known discovery
      try {
        const oidcRes = await fetch(`https://${domain}/.well-known/openid-configuration`, {
          method: 'GET',
          redirect: 'follow',
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (oidcRes.ok) {
          const oidcJson: unknown = await oidcRes.json();
          signals.push(...extractOidcHosts(oidcJson));
        }
      } catch {
        // Ignore missing or non-JSON OIDC discovery endpoints
      }
    }

    const candidates = filterPassiveCandidates(signals, entity, denylist);

    return {
      entity: `${entity.category}/${entity.id}`,
      queriedDomains: primaryDomains,
      candidates,
      wafBlocked: Array.from(wafBlockedSet).sort(),
      errors,
    };
  }

  async function worker(): Promise<void> {
    while (cursor < sharded.length) {
      const entity = sharded[cursor++];
      results.push(await inspectEntity(entity));
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, sharded.length) }, () => worker()));
  return results.sort((a, b) => a.entity.localeCompare(b.entity));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function discoverCtLogs(
  rootDir: string,
  options: CtDiscoveryOptions = {},
): Promise<CtDiscoveryResult[]> {
  const entities = loadEntities(rootDir);
  const denylist = loadDenylist(rootDir);
  const isDenied = createDenylistChecker(denylist);
  const isCoveredGlobally = createGlobalDatasetChecker(entities);

  const sharded = selectShard(entities, options.shardIndex, options.shardTotal);
  const delayMs = options.delayMs ?? 1500;
  const timeoutMs = options.timeoutMs ?? 15000;
  const results: CtDiscoveryResult[] = [];

  for (let i = 0; i < sharded.length; i++) {
    const entity = sharded[i];
    const primary =
      entity.domains.find((d) => d.type === 'suffix' && d.role === 'primary') ??
      entity.domains.find((d) => d.type === 'suffix');

    if (!primary) continue;

    if (i > 0 && delayMs > 0) {
      await sleep(delayMs);
    }

    const url = `https://crt.sh/?q=%25.${encodeURIComponent(primary.domain)}&output=json`;
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (!response.ok) {
        results.push({
          entity: `${entity.category}/${entity.id}`,
          queriedDomain: primary.domain,
          candidates: [],
          error: `HTTP ${response.status} ${response.statusText}`,
        });
        continue;
      }

      const rows = (await response.json()) as Array<{ name_value?: string }>;
      const discovered = new Set<string>();
      for (const row of rows) {
        if (!row.name_value) continue;
        for (const rawName of row.name_value.split(/\r?\n/)) {
          const cleaned = rawName.trim().toLowerCase().replace(/^\*\./, '');
          const registrable = normalizeToRegistrableDomain(cleaned);
          if (registrable && !isDenied(registrable, 'suffix') && !isCoveredGlobally(registrable, 'suffix')) {
            discovered.add(registrable);
          }
        }
      }

      results.push({
        entity: `${entity.category}/${entity.id}`,
        queriedDomain: primary.domain,
        candidates: Array.from(discovered).sort(),
      });
    } catch (err) {
      results.push({
        entity: `${entity.category}/${entity.id}`,
        queriedDomain: primary.domain,
        candidates: [],
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}

export function checkDiffGuardrail(
  baselineIndexPath: string,
  currentIndexPath: string,
): DiffGuardrailResult {
  const baseline = JSON.parse(fs.readFileSync(baselineIndexPath, 'utf8')) as BuildIndexFile;
  const current = JSON.parse(fs.readFileSync(currentIndexPath, 'utf8')) as BuildIndexFile;

  const baselineTotal = (baseline.entities ?? []).reduce((sum, e) => sum + e.domain_count, 0);
  const currentTotal = (current.entities ?? []).reduce((sum, e) => sum + e.domain_count, 0);
  const totalDropPct =
    baselineTotal > 0 ? ((baselineTotal - currentTotal) / baselineTotal) * 100 : 0;

  const violations: string[] = [];
  if (totalDropPct > 5) {
    violations.push(
      `Total domains dropped by ${totalDropPct.toFixed(2)}% (${baselineTotal} -> ${currentTotal}, limit 5%)`,
    );
  }

  const currentBundles = new Map((current.bundles ?? []).map((b) => [b.id, b.domain_count]));
  for (const b of baseline.bundles ?? []) {
    const currCount = currentBundles.get(b.id) ?? 0;
    if (b.domain_count > 0) {
      const dropPct = ((b.domain_count - currCount) / b.domain_count) * 100;
      if (dropPct > 10) {
        violations.push(
          `Bundle "${b.id}" dropped by ${dropPct.toFixed(2)}% (${b.domain_count} -> ${currCount}, limit 10%)`,
        );
      }
    }
  }

  return {
    ok: violations.length === 0,
    baselineTotal,
    currentTotal,
    totalDropPct,
    violations,
  };
}
