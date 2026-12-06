export type DomainMatchType = 'suffix' | 'exact';

export interface DomainEntry {
  domain: string;
  type: DomainMatchType;
  note?: string;
  source?: string;
}

export interface EntitySource {
  id: string;
  name: string;
  category: string;
  region: string;
  website?: string;
  domains: DomainEntry[];
  filePath: string;
}

export interface ExclusiveGroup {
  name: string;
  categories: string[];
}

export interface BundleDefinition {
  description: string;
  include_categories: string[];
}

export interface BundlesConfig {
  exclusive_groups: ExclusiveGroup[];
  bundles: Record<string, BundleDefinition>;
}

export interface DenylistEntry {
  domain: string;
  reason: string;
}

export interface DenylistConfig {
  domains: DenylistEntry[];
}

export interface UpstreamEntry {
  entity: string;
  provider: 'v2fly-dlc';
  url: string;
}

export interface UpstreamsConfig {
  upstreams: UpstreamEntry[];
}

export interface ValidationIssue {
  level: 'error' | 'warning';
  code: string;
  message: string;
  filePath?: string;
}
