import fs from 'node:fs';
import path from 'node:path';
import { parse } from 'yaml';
import type {
  BundlesConfig,
  DenylistConfig,
  DomainEntry,
  EntitySource,
  UpstreamsConfig,
} from './types.js';

function readYamlFile<T>(filePath: string): T {
  const raw = fs.readFileSync(filePath, 'utf8');
  return parse(raw) as T;
}

export function loadDenylist(rootDir: string): DenylistConfig {
  const data = readYamlFile<DenylistConfig>(path.join(rootDir, 'config', 'denylist.yaml'));
  return {
    domains: Array.isArray(data?.domains) ? data.domains : [],
  };
}

export function loadBundles(rootDir: string): BundlesConfig {
  const data = readYamlFile<BundlesConfig>(path.join(rootDir, 'config', 'bundles.yaml'));
  return {
    exclusive_groups: Array.isArray(data?.exclusive_groups) ? data.exclusive_groups : [],
    bundles: data?.bundles ?? {},
  };
}

export function loadUpstreams(rootDir: string): UpstreamsConfig {
  const data = readYamlFile<UpstreamsConfig>(path.join(rootDir, 'config', 'upstreams.yaml'));
  return {
    upstreams: Array.isArray(data?.upstreams) ? data.upstreams : [],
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
        };
      });

      entities.push({
        id: String(raw?.id ?? ''),
        name: String(raw?.name ?? ''),
        category: String(raw?.category ?? ''),
        region: String(raw?.region ?? ''),
        website: raw?.website ? String(raw.website) : undefined,
        domains,
        filePath,
      });
    }
  }

  return entities;
}
