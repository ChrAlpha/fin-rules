import dns from 'node:dns/promises';
import { loadDenylist, loadEntities, loadUpstreams } from './loader.js';
import { DomainSuffixTrie } from './trie.js';
import { isValidDomain } from './validate.js';

export interface DnsCheckFailure {
  domain: string;
  entity: string;
  code: string;
}

async function resolveDomainAlive(domain: string): Promise<{ alive: boolean; code?: string }> {
  try {
    await dns.resolveNs(domain);
    return { alive: true };
  } catch (nsErr) {
    try {
      await dns.resolve4(domain);
      return { alive: true };
    } catch {
      const code = (nsErr as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
      return { alive: false, code };
    }
  }
}

export async function checkDnsLiveness(rootDir: string, concurrency = 8): Promise<DnsCheckFailure[]> {
  const entities = loadEntities(rootDir);
  const tasks: Array<{ domain: string; entity: string }> = [];

  for (const entity of entities) {
    for (const entry of entity.domains) {
      tasks.push({ domain: entry.domain, entity: `${entity.category}/${entity.id}` });
    }
  }

  const failures: DnsCheckFailure[] = [];
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < tasks.length) {
      const current = tasks[cursor++];
      const res = await resolveDomainAlive(current.domain);
      if (!res.alive) {
        failures.push({
          domain: current.domain,
          entity: current.entity,
          code: res.code ?? 'UNKNOWN',
        });
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, () => worker()));
  return failures.sort((a, b) => a.entity.localeCompare(b.entity) || a.domain.localeCompare(b.domain));
}

export interface UpstreamDiffResult {
  entity: string;
  url: string;
  candidates: string[];
  error?: string;
}

export function parseV2flyDlc(content: string): string[] {
  const domains: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('include:') || line.startsWith('regexp:') || line.startsWith('keyword:')) {
      continue;
    }
    const token = line.split(/\s+/)[0];
    const cleaned = token.replace(/^(?:full|domain):/, '').toLowerCase();
    if (isValidDomain(cleaned)) {
      domains.push(cleaned);
    }
  }
  return Array.from(new Set(domains)).sort();
}

export async function checkUpstreams(rootDir: string): Promise<UpstreamDiffResult[]> {
  const entities = loadEntities(rootDir);
  const denylist = loadDenylist(rootDir);
  const { upstreams } = loadUpstreams(rootDir);

  const denylistTrie = new DomainSuffixTrie();
  for (const item of denylist.domains) {
    denylistTrie.insert(item.domain);
  }

  const entityMap = new Map(entities.map((e) => [`${e.category}/${e.id}`, e]));
  const results: UpstreamDiffResult[] = [];

  for (const upstream of upstreams) {
    const entity = entityMap.get(upstream.entity);
    if (!entity) {
      results.push({
        entity: upstream.entity,
        url: upstream.url,
        candidates: [],
        error: `Local entity "${upstream.entity}" not found`,
      });
      continue;
    }

    const existingTrie = new DomainSuffixTrie();
    for (const d of entity.domains) {
      existingTrie.insert(d.domain);
    }

    try {
      const response = await fetch(upstream.url);
      if (!response.ok) {
        results.push({
          entity: upstream.entity,
          url: upstream.url,
          candidates: [],
          error: `HTTP ${response.status} ${response.statusText}`,
        });
        continue;
      }
      const text = await response.text();
      const upstreamDomains = parseV2flyDlc(text);
      const candidates = upstreamDomains.filter(
        (d) => !denylistTrie.findCoveringSuffix(d) && !existingTrie.findCoveringSuffix(d),
      );
      results.push({
        entity: upstream.entity,
        url: upstream.url,
        candidates,
      });
    } catch (err) {
      results.push({
        entity: upstream.entity,
        url: upstream.url,
        candidates: [],
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}
