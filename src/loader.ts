import fs from 'node:fs';
import path from 'node:path';
import { parse } from 'yaml';
import type {
  BundleDefinition,
  BundlesConfig,
  ConfidenceLevel,
  CoverageLevel,
  DenylistConfig,
  DenylistEntry,
  DenylistPolicy,
  DomainEntry,
  DomainRole,
  EntitySource,
  Provenance,
  ProvenanceMethod,
  UpstreamEntry,
  UpstreamProvider,
  UpstreamsConfig,
} from './types.js';

function readYamlFile<T>(filePath: string): T {
  const raw = fs.readFileSync(filePath, 'utf8');
  return parse(raw) as T;
}

export function loadDenylist(rootDir: string): DenylistConfig {
  const data = readYamlFile<{ domains?: Array<Record<string, unknown>> }>(
    path.join(rootDir, 'config', 'denylist.yaml'),
  );
  const rawDomains = Array.isArray(data?.domains) ? data.domains : [];
  const domains: DenylistEntry[] = rawDomains.map((item) => ({
    domain: String(item.domain ?? ''),
    reason: String(item.reason ?? ''),
    policy: (item.policy === 'exact-only' ? 'exact-only' : 'block') as DenylistPolicy,
  }));
  return { domains };
}

export function loadBundles(rootDir: string): BundlesConfig {
  const data = readYamlFile<{
    exclusive_groups?: BundlesConfig['exclusive_groups'];
    bundles?: Record<string, Record<string, unknown>>;
  }>(path.join(rootDir, 'config', 'bundles.yaml'));

  const bundles: Record<string, BundleDefinition> = {};
  for (const [name, raw] of Object.entries(data?.bundles ?? {})) {
    const def: BundleDefinition = {
      description: String(raw?.description ?? ''),
      include_categories: Array.isArray(raw?.include_categories)
        ? raw.include_categories.map(String)
        : [],
    };
    if (raw?.min_coverage !== undefined) {
      def.min_coverage = String(raw.min_coverage) as CoverageLevel;
    }
    bundles[name] = def;
  }

  return {
    exclusive_groups: Array.isArray(data?.exclusive_groups) ? data.exclusive_groups : [],
    bundles,
  };
}

export function loadUpstreams(rootDir: string): UpstreamsConfig {
  const data = readYamlFile<{ upstreams?: Array<Record<string, unknown>> }>(
    path.join(rootDir, 'config', 'upstreams.yaml'),
  );
  const rawUpstreams = Array.isArray(data?.upstreams) ? data.upstreams : [];
  const upstreams: UpstreamEntry[] = rawUpstreams.map((item) => {
    const entry: UpstreamEntry = {
      entity: String(item.entity ?? ''),
      provider: String(item.provider ?? 'v2fly-dlc') as UpstreamProvider,
      url: String(item.url ?? ''),
    };
    if (typeof item.followIncludes === 'boolean') {
      entry.followIncludes = item.followIncludes;
    }
    if (Array.isArray(item.allowTlds)) {
      entry.allowTlds = item.allowTlds.map(String);
    }
    if (Array.isArray(item.excludePatterns)) {
      entry.excludePatterns = item.excludePatterns.map(String);
    }
    return entry;
  });
  return { upstreams };
}

function parseProvenance(raw: unknown): Provenance | undefined {
  if (!raw || typeof raw !== 'object') {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (obj.method === undefined && obj.ref === undefined) {
    return undefined;
  }
  return {
    method: String(obj.method ?? '') as ProvenanceMethod,
    ref: String(obj.ref ?? ''),
  };
}

export function loadEntities(rootDir: string): EntitySource[] {
  const sourceDir = path.join(rootDir, 'source');
  if (!fs.existsSync(sourceDir)) {
    return [];
  }

  const categories = fs
    .readdirSync(sourceDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();

  const entities: EntitySource[] = [];

  for (const category of categories) {
    const categoryDir = path.join(sourceDir, category);
    const files = fs
      .readdirSync(categoryDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && (entry.name.endsWith('.yaml') || entry.name.endsWith('.yml')))
      .map((entry) => entry.name)
      .sort();

    for (const file of files) {
      const filePath = path.join(categoryDir, file);
      const raw = readYamlFile<Record<string, unknown>>(filePath);
      const rawDomains = Array.isArray(raw?.domains) ? raw.domains : [];
      const domains: DomainEntry[] = rawDomains.map((item) => {
        if (typeof item === 'string') {
          return { domain: item, type: 'suffix' };
        }
        const entry = item as Record<string, unknown>;
        return {
          domain: String(entry.domain ?? ''),
          type: entry.type === 'exact' ? 'exact' : 'suffix',
          note: entry.note ? String(entry.note) : undefined,
          source: entry.source ? String(entry.source) : undefined,
          role: entry.role !== undefined ? (String(entry.role) as DomainRole) : undefined,
          confidence:
            entry.confidence !== undefined
              ? (String(entry.confidence) as ConfidenceLevel)
              : undefined,
          verified_at: entry.verified_at !== undefined ? String(entry.verified_at) : undefined,
          provenance: parseProvenance(entry.provenance),
        };
      });

      entities.push({
        id: String(raw?.id ?? ''),
        name: String(raw?.name ?? ''),
        category: String(raw?.category ?? ''),
        region: String(raw?.region ?? ''),
        website: raw?.website ? String(raw.website) : undefined,
        coverage: raw?.coverage !== undefined ? (String(raw.coverage) as CoverageLevel) : undefined,
        audited_at: raw?.audited_at !== undefined ? String(raw.audited_at) : undefined,
        audit_note: raw?.audit_note !== undefined ? String(raw.audit_note) : undefined,
        domains,
        filePath,
      });
    }
  }

  return entities;
}
