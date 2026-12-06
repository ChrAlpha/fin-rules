import fs from 'node:fs';
import path from 'node:path';
import { loadBundles, loadDenylist, loadEntities } from './loader.js';
import { renderIndexHtml, type DatasetIndex, type IndexBundleItem, type IndexEntityItem } from './pages.js';
import { minimizeDomainSet } from './trie.js';
import { validateDataset } from './validate.js';
import type { CoverageLevel, CoverageSummary, DomainEntry, EntitySource } from './types.js';

const COVERAGE_RANK: Record<CoverageLevel, number> = {
  stub: 0,
  partial: 1,
  verified: 2,
};

function meetsMinCoverage(coverage: CoverageLevel, minCoverage?: CoverageLevel): boolean {
  if (!minCoverage) return true;
  return COVERAGE_RANK[coverage] >= COVERAGE_RANK[minCoverage];
}

function emptyCoverageSummary(): CoverageSummary {
  return { verified: 0, partial: 0, stub: 0 };
}

function writeFileEnsureDir(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function formatPlain(suffix: string[], exact: string[]): string {
  const lines = [...suffix, ...exact].sort();
  return lines.length === 0 ? '' : lines.join('\n') + '\n';
}

function formatDomainset(suffix: string[], exact: string[]): string {
  const lines = [...suffix.map((d) => `.${d}`), ...exact];
  return lines.length === 0 ? '' : lines.join('\n') + '\n';
}

function formatClassical(suffix: string[], exact: string[]): string {
  const lines = [
    ...suffix.map((d) => `DOMAIN-SUFFIX,${d}`),
    ...exact.map((d) => `DOMAIN,${d}`),
  ];
  return lines.length === 0 ? '' : lines.join('\n') + '\n';
}

function formatMihomoYaml(suffix: string[], exact: string[]): string {
  if (suffix.length === 0 && exact.length === 0) {
    return 'payload: []\n';
  }
  const lines = [
    'payload:',
    ...suffix.map((d) => `  - '+.${d}'`),
    ...exact.map((d) => `  - '${d}'`),
  ];
  return lines.join('\n') + '\n';
}

function formatSingBoxJson(suffix: string[], exact: string[]): string {
  if (suffix.length === 0 && exact.length === 0) {
    return JSON.stringify({ version: 2, rules: [] }, null, 2) + '\n';
  }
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
  const entitiesByCategory = new Map<string, EntitySource[]>();
  const overallCoverage = emptyCoverageSummary();

  for (const entity of entities) {
    const coverage: CoverageLevel = entity.coverage ?? 'stub';
    overallCoverage[coverage] += 1;

    const relPath = path.join('entities', entity.category, entity.id);
    const stats = writeAllFormats(outDir, relPath, entity.domains);

    const item: IndexEntityItem = {
      id: entity.id,
      name: entity.name,
      category: entity.category,
      region: entity.region,
      website: entity.website,
      coverage,
      domain_count: stats.totalCount,
      files: {
        plain: `plain/${relPath}.txt`,
        domainset: `formats/domainset/${relPath}.txt`,
        classical: `formats/classical/${relPath}.list`,
        mihomo: `formats/mihomo/${relPath}.yaml`,
        sing_box: `formats/sing-box/${relPath}.json`,
      },
    };
    if (entity.audited_at !== undefined) item.audited_at = entity.audited_at;
    if (entity.audit_note !== undefined) item.audit_note = entity.audit_note;
    entityMetadata.push(item);

    const catList = entitiesByCategory.get(entity.category) ?? [];
    catList.push(entity);
    entitiesByCategory.set(entity.category, catList);
  }

  const bundleMetadata: IndexBundleItem[] = [];
  for (const [bundleName, def] of Object.entries(bundles.bundles)) {
    const combined: DomainEntry[] = [];
    const bundleCoverage = emptyCoverageSummary();

    for (const cat of def.include_categories) {
      for (const entity of entitiesByCategory.get(cat) ?? []) {
        const coverage: CoverageLevel = entity.coverage ?? 'stub';
        if (!meetsMinCoverage(coverage, def.min_coverage)) {
          continue;
        }
        bundleCoverage[coverage] += 1;
        combined.push(...entity.domains);
      }
    }

    const relPath = path.join('bundles', bundleName);
    const stats = writeAllFormats(outDir, relPath, combined);

    const bundleItem: IndexBundleItem = {
      id: bundleName,
      description: def.description,
      include_categories: def.include_categories,
      coverage_summary: bundleCoverage,
      domain_count: stats.totalCount,
      files: {
        plain: `plain/${relPath}.txt`,
        domainset: `formats/domainset/${relPath}.txt`,
        classical: `formats/classical/${relPath}.list`,
        mihomo: `formats/mihomo/${relPath}.yaml`,
        sing_box: `formats/sing-box/${relPath}.json`,
      },
    };
    if (def.min_coverage !== undefined) bundleItem.min_coverage = def.min_coverage;
    bundleMetadata.push(bundleItem);
  }

  const index: DatasetIndex = {
    generated_at: new Date().toISOString(),
    entity_count: entityMetadata.length,
    bundle_count: bundleMetadata.length,
    coverage_summary: overallCoverage,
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
