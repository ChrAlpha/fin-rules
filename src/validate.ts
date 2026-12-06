import path from 'node:path';
import { loadBundles, loadDenylist, loadEntities } from './loader.js';
import { DomainSuffixTrie } from './trie.js';
import type { BundlesConfig, DenylistConfig, EntitySource, ValidationIssue } from './types.js';

const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function isValidDomain(domain: string): boolean {
  return domain.length <= 253 && DOMAIN_REGEX.test(domain);
}

export function validateDataset(
  entities: EntitySource[],
  bundles: BundlesConfig,
  denylist: DenylistConfig,
): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const denylistTrie = new DomainSuffixTrie();

  for (const item of denylist.domains) {
    if (!isValidDomain(item.domain)) {
      issues.push({
        level: 'error',
        code: 'INVALID_DENYLIST_DOMAIN',
        message: `Denylist domain "${item.domain}" is not a valid lowercase hostname`,
      });
      continue;
    }
    denylistTrie.insert(item.domain, `${item.domain} (${item.reason})`);
  }

  const categories = new Set<string>();
  const domainToCategories = new Map<string, Set<string>>();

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

      const denied = denylistTrie.findCoveringSuffix(entry.domain);
      if (denied) {
        issues.push({
          level: 'error',
          code: 'DENYLIST_MATCH',
          message: `Domain "${entry.domain}" matches denylist entry: ${denied}`,
          filePath: entity.filePath,
        });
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
  for (const group of bundles.exclusive_groups) {
    const groupCategories = new Set(group.categories);
    for (const [domain, cats] of domainToCategories.entries()) {
      const matched = Array.from(cats).filter((c) => groupCategories.has(c));
      if (matched.length > 1) {
        issues.push({
          level: 'error',
          code: 'EXCLUSIVE_GROUP_CONFLICT',
          message: `Domain "${domain}" appears in mutually exclusive categories [${matched.join(', ')}] (group: ${group.name})`,
        });
      }
    }
  }

  // Check bundle references.
  for (const [bundleName, def] of Object.entries(bundles.bundles)) {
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
