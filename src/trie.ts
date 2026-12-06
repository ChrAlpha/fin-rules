/**
 * Reversed-label suffix trie for fast domain suffix containment and deduplication.
 */
interface TrieNode {
  children: Map<string, TrieNode>;
  terminalValue?: string;
}

export class DomainSuffixTrie {
  private readonly root: TrieNode = { children: new Map() };

  private splitLabels(domain: string): string[] {
    return domain.toLowerCase().split('.').reverse();
  }

  insert(domain: string, value = domain): void {
    let node = this.root;
    for (const label of this.splitLabels(domain)) {
      let next = node.children.get(label);
      if (!next) {
        next = { children: new Map() };
        node.children.set(label, next);
      }
      node = next;
    }
    node.terminalValue = value;
  }

  /**
   * Returns the covering suffix value if `domain` equals or is a subdomain of an inserted suffix.
   */
  findCoveringSuffix(domain: string): string | undefined {
    let node = this.root;
    for (const label of this.splitLabels(domain)) {
      const next = node.children.get(label);
      if (!next) {
        return undefined;
      }
      if (next.terminalValue !== undefined) {
        return next.terminalValue;
      }
      node = next;
    }
    return undefined;
  }

  /**
   * Returns the strictly broader parent suffix if `domain` is a strict subdomain of an inserted suffix.
   */
  findStrictParentSuffix(domain: string): string | undefined {
    const labels = this.splitLabels(domain);
    let node = this.root;
    for (let i = 0; i < labels.length - 1; i++) {
      const next = node.children.get(labels[i]);
      if (!next) {
        return undefined;
      }
      if (next.terminalValue !== undefined) {
        return next.terminalValue;
      }
      node = next;
    }
    return undefined;
  }
}

/**
 * Deduplicates and prunes domains covered by broader suffix rules.
 * Returns sorted minimal lists of suffix and exact domains.
 */
export function minimizeDomainSet(entries: Array<{ domain: string; type: 'suffix' | 'exact' }>): {
  suffix: string[];
  exact: string[];
} {
  const uniqueSuffix = Array.from(
    new Set(entries.filter((e) => e.type === 'suffix').map((e) => e.domain.toLowerCase())),
  ).sort((a, b) => a.split('.').length - b.split('.').length || a.localeCompare(b));

  const trie = new DomainSuffixTrie();
  const keptSuffix: string[] = [];

  for (const domain of uniqueSuffix) {
    if (!trie.findCoveringSuffix(domain)) {
      trie.insert(domain);
      keptSuffix.push(domain);
    }
  }

  const keptExact = Array.from(
    new Set(
      entries
        .filter((e) => e.type === 'exact')
        .map((e) => e.domain.toLowerCase())
        .filter((domain) => !trie.findCoveringSuffix(domain)),
    ),
  ).sort();

  return {
    suffix: keptSuffix.sort(),
    exact: keptExact,
  };
}
