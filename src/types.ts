export type DomainMatchType = 'suffix' | 'exact';

export type DomainRole =
  | 'primary'
  | 'api'
  | 'static'
  | 'auth'
  | '3ds'
  | 'kyc'
  | 'legacy'
  | 'shortlink';

export type ConfidenceLevel = 'high' | 'medium' | 'low';

export type CoverageLevel = 'verified' | 'partial' | 'stub';

export interface CoverageSummary {
  verified: number;
  partial: number;
  stub: number;
}

export type ProvenanceMethod =
  | 'official-docs'
  | 'ct-log'
  | 'upstream-dlc'
  | 'upstream-list'
  | 'csp'
  | 'dns-spf'
  | 'registry'
  | 'manual';

export interface Provenance {
  method: ProvenanceMethod;
  ref: string;
}

export interface DomainEntry {
  domain: string;
  type: DomainMatchType;
  note?: string;
  source?: string;
  role?: DomainRole;
  confidence?: ConfidenceLevel;
  verified_at?: string;
  provenance?: Provenance;
}

export interface EntitySource {
  id: string;
  name: string;
  category: string;
  region: string;
  website?: string;
  coverage?: CoverageLevel;
  audited_at?: string;
  audit_note?: string;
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
  min_coverage?: CoverageLevel;
}

export interface BundlesConfig {
  exclusive_groups: ExclusiveGroup[];
  bundles: Record<string, BundleDefinition>;
}

export type DenylistPolicy = 'block' | 'exact-only';

export interface DenylistEntry {
  domain: string;
  reason: string;
  policy?: DenylistPolicy;
}

export interface DenylistConfig {
  domains: DenylistEntry[];
}

export type UpstreamProvider =
  | 'v2fly-dlc'
  | 'classical-list'
  | 'plain-domain'
  | 'vendor-json';

export interface UpstreamEntry {
  entity: string;
  provider: UpstreamProvider;
  url: string;
  followIncludes?: boolean;
  allowTlds?: string[];
  excludePatterns?: string[];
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
