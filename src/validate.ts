import path from 'node:path';
import { parse as parseDomain } from 'tldts';
import { loadBundles, loadDenylist, loadEntities } from './loader.js';
import { DomainSuffixTrie } from './trie.js';
import type { BundlesConfig, DenylistConfig, EntitySource, ValidationIssue } from './types.js';

const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const DATE_YYYY_MM_DD_REGEX = /^\d{4}-\d{2}-\d{2}$/;

const VALID_ROLES = new Set([
  'primary',
  'api',
  'static',
  'auth',
  '3ds',
  'kyc',
  'legacy',
  'shortlink',
]);

const VALID_CONFIDENCE_LEVELS = new Set(['high', 'medium', 'low']);
const VALID_COVERAGE_LEVELS = new Set(['verified', 'partial', 'stub']);

export function isValidDomain(domain: string): boolean {
  return domain.length <= 253 && DOMAIN_REGEX.test(domain);
}

export function validateDataset(
  entities: EntitySource[],
  bundles: BundlesConfig,
  denylist: DenylistConfig,
): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const blockDenylistTrie = new DomainSuffixTrie();
  const exactOnlyDenylistTrie = new DomainSuffixTrie();
  const exactOnlyRoots = new Map<string, string>();

  for (const item of denylist.domains) {
    if (!isValidDomain(item.domain)) {
      issues.push({
        level: 'error',
        code: 'INVALID_DENYLIST_DOMAIN',
        message: `Denylist domain "${item.domain}" is not a valid lowercase hostname`,
      });
      continue;
    }
    const label = `${item.domain} (${item.reason})`;
    if (item.policy === 'exact-only') {
      exactOnlyDenylistTrie.insert(item.domain, label);
      exactOnlyRoots.set(item.domain, label);
    } else {
      blockDenylistTrie.insert(item.domain, label);
    }
  }

  const categories = new Set<string>();
  const domainToCategories = new Map<string, Set<string>>();
  const domainToEntities = new Map<string, Set<string>>();

  for (const entity of entities) {
    const expectedCategory = path.basename(path.dirname(entity.filePath));
    const expectedId = path.basename(entity.filePath, path.extname(entity.filePath));

    if (!entity.id || entity.id !== expectedId) {
      issues.push({
        level: 'error',
        code: 'ENTITY_ID_MISMATCH',
        message: `Entity id "${entity.id}" must match filename "${expectedId}"`,
        filePath: entity.filePath,
      });
    }

    if (!entity.category || entity.category !== expectedCategory) {
      issues.push({
        level: 'error',
        code: 'ENTITY_CATEGORY_MISMATCH',
        message: `Entity category "${entity.category}" must match directory "${expectedCategory}"`,
        filePath: entity.filePath,
      });
    }

    if (!entity.name) {
      issues.push({
        level: 'error',
        code: 'MISSING_ENTITY_NAME',
        message: 'Entity must define a non-empty name',
        filePath: entity.filePath,
      });
    }

    if (entity.domains.length === 0) {
      issues.push({
        level: 'error',
        code: 'EMPTY_ENTITY_DOMAINS',
        message: 'Entity must contain at least one domain',
        filePath: entity.filePath,
      });
    }

    if (entity.coverage === undefined || entity.coverage === ('' as never)) {
      issues.push({
        level: 'error',
        code: 'MISSING_COVERAGE',
        message: 'Entity must define a coverage level (verified, partial, or stub)',
        filePath: entity.filePath,
      });
    } else if (!VALID_COVERAGE_LEVELS.has(entity.coverage)) {
      issues.push({
        level: 'error',
        code: 'INVALID_COVERAGE',
        message: `Entity "${entity.id}" has invalid coverage "${entity.coverage}" (expected verified, partial, or stub)`,
        filePath: entity.filePath,
      });
    }

    if (entity.audited_at !== undefined && !DATE_YYYY_MM_DD_REGEX.test(entity.audited_at)) {
      issues.push({
        level: 'error',
        code: 'INVALID_AUDITED_AT',
        message: `Entity "${entity.id}" has invalid audited_at "${entity.audited_at}" (expected YYYY-MM-DD)`,
        filePath: entity.filePath,
      });
    }

    if (entity.coverage === 'verified' && !entity.audited_at) {
      issues.push({
        level: 'error',
        code: 'VERIFIED_MISSING_AUDITED_AT',
        message: `Verified entity "${entity.id}" must specify audited_at (YYYY-MM-DD)`,
        filePath: entity.filePath,
      });
    }

    categories.add(entity.category);

    const seenInEntity = new Set<string>();
    const entitySuffixTrie = new DomainSuffixTrie();

    for (const entry of entity.domains) {
      if (!isValidDomain(entry.domain)) {
        issues.push({
          level: 'error',
          code: 'INVALID_DOMAIN',
          message: `Domain "${entry.domain}" is not a valid lowercase hostname`,
          filePath: entity.filePath,
        });
        continue;
      }

      if (entry.type === 'suffix') {
        const parsed = parseDomain(entry.domain);
        if (parsed.publicSuffix === entry.domain || !parsed.domain) {
          issues.push({
            level: 'error',
            code: 'PUBLIC_SUFFIX_NOT_ALLOWED',
            message: `Suffix domain "${entry.domain}" is a public suffix and cannot be used as a suffix rule`,
            filePath: entity.filePath,
          });
        }
      }

      if (entry.role !== undefined && !VALID_ROLES.has(entry.role)) {
        issues.push({
          level: 'error',
          code: 'INVALID_DOMAIN_ROLE',
          message: `Domain "${entry.domain}" has invalid role "${entry.role}"`,
          filePath: entity.filePath,
        });
      }

      if (entry.confidence !== undefined && !VALID_CONFIDENCE_LEVELS.has(entry.confidence)) {
        issues.push({
          level: 'error',
          code: 'INVALID_CONFIDENCE_LEVEL',
          message: `Domain "${entry.domain}" has invalid confidence "${entry.confidence}"`,
          filePath: entity.filePath,
        });
      }

      if (entry.verified_at !== undefined && !DATE_YYYY_MM_DD_REGEX.test(entry.verified_at)) {
        issues.push({
          level: 'error',
          code: 'INVALID_VERIFIED_AT',
          message: `Domain "${entry.domain}" has invalid verified_at "${entry.verified_at}" (expected YYYY-MM-DD)`,
          filePath: entity.filePath,
        });
      }

      if (
        entity.coverage === 'verified' &&
        (!entry.role || !entry.provenance || !entry.provenance.method || !entry.provenance.ref)
      ) {
        issues.push({
          level: 'error',
          code: 'VERIFIED_DOMAIN_MISSING_METADATA',
          message: `Domain "${entry.domain}" in verified entity "${entity.id}" must specify both role and provenance`,
          filePath: entity.filePath,
        });
      }

      const key = `${entry.type}:${entry.domain}`;
      if (seenInEntity.has(key)) {
        issues.push({
          level: 'error',
          code: 'DUPLICATE_DOMAIN',
          message: `Duplicate domain "${entry.domain}" (${entry.type}) in entity "${entity.id}"`,
          filePath: entity.filePath,
        });
      }
      seenInEntity.add(key);

      const blocked = blockDenylistTrie.findCoveringSuffix(entry.domain);
      if (blocked) {
        issues.push({
          level: 'error',
          code: 'DENYLIST_MATCH',
          message: `Domain "${entry.domain}" matches denylist entry: ${blocked}`,
          filePath: entity.filePath,
        });
      } else if (entry.type === 'suffix') {
        const exactOnlyMatch = exactOnlyDenylistTrie.findCoveringSuffix(entry.domain);
        if (exactOnlyMatch) {
          issues.push({
            level: 'error',
            code: 'DENYLIST_EXACT_ONLY',
            message: `Suffix domain "${entry.domain}" matches exact-only denylist entry: ${exactOnlyMatch}`,
            filePath: entity.filePath,
          });
        }
      } else {
        const exactOnlyRoot = exactOnlyRoots.get(entry.domain);
        if (exactOnlyRoot) {
          issues.push({
            level: 'error',
            code: 'DENYLIST_EXACT_ONLY',
            message: `Exact domain "${entry.domain}" cannot match exact-only denylist root: ${exactOnlyRoot}`,
            filePath: entity.filePath,
          });
        }
      }

      if (entry.type === 'suffix') {
        entitySuffixTrie.insert(entry.domain);
      }

      let catSet = domainToCategories.get(entry.domain);
      if (!catSet) {
        catSet = new Set();
        domainToCategories.set(entry.domain, catSet);
      }
      catSet.add(entity.category);

      let entitySet = domainToEntities.get(entry.domain);
      if (!entitySet) {
        entitySet = new Set();
        domainToEntities.set(entry.domain, entitySet);
      }
      entitySet.add(`${entity.category}/${entity.id}`);
    }

    // Check for redundant subdomains within the same entity.
    for (const entry of entity.domains) {
      if (!isValidDomain(entry.domain)) continue;
      const parent =
        entry.type === 'suffix'
          ? entitySuffixTrie.findStrictParentSuffix(entry.domain)
          : entitySuffixTrie.findCoveringSuffix(entry.domain);
      if (parent) {
        issues.push({
          level: 'error',
          code: 'REDUNDANT_SUBDOMAIN',
          message: `Domain "${entry.domain}" (${entry.type}) is already covered by suffix "${parent}"`,
          filePath: entity.filePath,
        });
      }
    }
  }

  // Check exclusive group conflicts.
  const exclusiveConflictDomains = new Set<string>();
  for (const group of bundles.exclusive_groups) {
    const groupCategories = new Set(group.categories);
    for (const [domain, cats] of domainToCategories.entries()) {
      const matched = Array.from(cats).filter((c) => groupCategories.has(c));
      if (matched.length > 1) {
        exclusiveConflictDomains.add(domain);
        issues.push({
          level: 'error',
          code: 'EXCLUSIVE_GROUP_CONFLICT',
          message: `Domain "${domain}" appears in mutually exclusive categories [${matched.join(', ')}] (group: ${group.name})`,
        });
      }
    }
  }

  // Emit warnings for cross-entity duplicates outside exclusive-group errors.
  for (const [domain, ownerSet] of domainToEntities.entries()) {
    if (ownerSet.size > 1 && !exclusiveConflictDomains.has(domain)) {
      const owners = Array.from(ownerSet).sort();
      issues.push({
        level: 'warning',
        code: 'CROSS_ENTITY_DUPLICATE',
        message: `Domain "${domain}" appears in multiple entities: [${owners.join(', ')}]`,
      });
    }
  }

  // Check bundle references.
  for (const [bundleName, def] of Object.entries(bundles.bundles)) {
    if (def.min_coverage !== undefined && !VALID_COVERAGE_LEVELS.has(def.min_coverage)) {
      issues.push({
        level: 'error',
        code: 'INVALID_BUNDLE_MIN_COVERAGE',
        message: `Bundle "${bundleName}" has invalid min_coverage "${def.min_coverage}" (expected verified, partial, or stub)`,
      });
    }
    if (!Array.isArray(def.include_categories) || def.include_categories.length === 0) {
      issues.push({
        level: 'error',
        code: 'EMPTY_BUNDLE',
        message: `Bundle "${bundleName}" must include at least one category`,
      });
      continue;
    }
    for (const cat of def.include_categories) {
      if (!categories.has(cat)) {
        issues.push({
          level: 'error',
          code: 'UNKNOWN_BUNDLE_CATEGORY',
          message: `Bundle "${bundleName}" references unknown category "${cat}"`,
        });
      }
    }
  }

  return issues;
}

export function validateWorkspace(rootDir: string): ValidationIssue[] {
  const entities = loadEntities(rootDir);
  const bundles = loadBundles(rootDir);
  const denylist = loadDenylist(rootDir);
  return validateDataset(entities, bundles, denylist);
}
