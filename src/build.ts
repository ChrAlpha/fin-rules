import fs from 'node:fs';
import path from 'node:path';
import { loadBundles, loadDenylist, loadEntities } from './loader.js';
import { renderIndexHtml, type DatasetIndex, type IndexBundleItem, type IndexEntityItem } from './pages.js';
import { minimizeDomainSet } from './trie.js';
import { validateDataset } from './validate.js';
import type { DomainEntry } from './types.js';

function writeFileEnsureDir(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function formatPlain(suffix: string[], exact: string[]): string {
  return [...suffix, ...exact].sort().join('\n') + '\n';
}

function formatDomainset(suffix: string[], exact: string[]): string {
  const lines = [...suffix.map((d) => `.${d}`), ...exact];
  return lines.join('\n') + '\n';
}

function formatClassical(suffix: string[], exact: string[]): string {
  const lines = [
    ...suffix.map((d) => `DOMAIN-SUFFIX,${d}`),
    ...exact.map((d) => `DOMAIN,${d}`),
  ];
  return lines.join('\n') + '\n';
}

function formatMihomoYaml(suffix: string[], exact: string[]): string {
  const lines = [
    'payload:',
    ...suffix.map((d) => `  - '+.${d}'`),
    ...exact.map((d) => `  - '${d}'`),
  ];
  return lines.join('\n') + '\n';
}

function formatSingBoxJson(suffix: string[], exact: string[]): string {
  const rule: Record<string, string[]> = {};
  if (suffix.length > 0) rule.domain_suffix = suffix;
  if (exact.length > 0) rule.domain = exact;
  return JSON.stringify({ version: 2, rules: [rule] }, null, 2) + '\n';
}

function writeAllFormats(
  outDir: string,
  relPath: string,
  entries: DomainEntry[],
): { suffixCount: number; exactCount: number; totalCount: number } {
  const { suffix, exact } = minimizeDomainSet(entries);

  writeFileEnsureDir(path.join(outDir, 'plain', `${relPath}.txt`), formatPlain(suffix, exact));
  writeFileEnsureDir(
    path.join(outDir, 'formats', 'domainset', `${relPath}.txt`),
    formatDomainset(suffix, exact),
  );
  writeFileEnsureDir(
    path.join(outDir, 'formats', 'classical', `${relPath}.list`),
    formatClassical(suffix, exact),
  );
  writeFileEnsureDir(
    path.join(outDir, 'formats', 'mihomo', `${relPath}.yaml`),
    formatMihomoYaml(suffix, exact),
  );
  writeFileEnsureDir(
    path.join(outDir, 'formats', 'sing-box', `${relPath}.json`),
    formatSingBoxJson(suffix, exact),
  );

  return {
    suffixCount: suffix.length,
    exactCount: exact.length,
    totalCount: suffix.length + exact.length,
  };
}

export interface BuildSummary {
  entityCount: number;
  bundleCount: number;
  outDir: string;
}

export function buildDataset(rootDir: string, outDir = path.join(rootDir, 'dist')): BuildSummary {
  const entities = loadEntities(rootDir);
  const bundles = loadBundles(rootDir);
  const denylist = loadDenylist(rootDir);

  const issues = validateDataset(entities, bundles, denylist);
  const errors = issues.filter((i) => i.level === 'error');
  if (errors.length > 0) {
    const details = errors.map((e) => `[${e.code}] ${e.message}`).join('\n');
    throw new Error(`Validation failed with ${errors.length} error(s):\n${details}`);
  }

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const entityMetadata: IndexEntityItem[] = [];
  const entitiesByCategory = new Map<string, DomainEntry[]>();

  for (const entity of entities) {
    const relPath = path.join('entities', entity.category, entity.id);
    const stats = writeAllFormats(outDir, relPath, entity.domains);

    entityMetadata.push({
      id: entity.id,
      name: entity.name,
      category: entity.category,
      region: entity.region,
      website: entity.website,
      domain_count: stats.totalCount,
      files: {
        plain: `plain/${relPath}.txt`,
        domainset: `formats/domainset/${relPath}.txt`,
        classical: `formats/classical/${relPath}.list`,
        mihomo: `formats/mihomo/${relPath}.yaml`,
        sing_box: `formats/sing-box/${relPath}.json`,
      },
    });

    const catList = entitiesByCategory.get(entity.category) ?? [];
    catList.push(...entity.domains);
    entitiesByCategory.set(entity.category, catList);
  }

  const bundleMetadata: IndexBundleItem[] = [];
  for (const [bundleName, def] of Object.entries(bundles.bundles)) {
    const combined: DomainEntry[] = [];
    for (const cat of def.include_categories) {
      combined.push(...(entitiesByCategory.get(cat) ?? []));
    }

    const relPath = path.join('bundles', bundleName);
    const stats = writeAllFormats(outDir, relPath, combined);

    bundleMetadata.push({
      id: bundleName,
      description: def.description,
      include_categories: def.include_categories,
      domain_count: stats.totalCount,
      files: {
        plain: `plain/${relPath}.txt`,
        domainset: `formats/domainset/${relPath}.txt`,
        classical: `formats/classical/${relPath}.list`,
        mihomo: `formats/mihomo/${relPath}.yaml`,
        sing_box: `formats/sing-box/${relPath}.json`,
      },
    });
  }

  const index: DatasetIndex = {
    generated_at: new Date().toISOString(),
    entity_count: entityMetadata.length,
    bundle_count: bundleMetadata.length,
    bundles: bundleMetadata,
    entities: entityMetadata,
  };

  writeFileEnsureDir(path.join(outDir, 'metadata', 'index.json'), JSON.stringify(index, null, 2) + '\n');
  writeFileEnsureDir(path.join(outDir, 'index.html'), renderIndexHtml(index));
  writeFileEnsureDir(path.join(outDir, '.nojekyll'), '');

  return {
    entityCount: entityMetadata.length,
    bundleCount: bundleMetadata.length,
    outDir,
  };
}
