// Core entity detection and investigation (Threat Intelligence + reference
// knowledge, then the deterministic Reasoning Engine). Every other subsystem
// module builds on the Entity/InvestigationSummary types defined here.

import { post, postQuery } from "./client";
import type { CorrelationSummary } from "./workspace";
import type { ExposureSummary } from "./exposure";

export type EntityType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "email"
  | "md5"
  | "sha1"
  | "sha256"
  | "cve"
  | "cwe"
  | "capec"
  | "mitre_technique"
  | "registry_key"
  | "process_name"
  | "powershell_command"
  | "windows_api"
  | "file_name"
  | "threat_actor"
  | "malware_family"
  | "freetext"
  | "unknown";

export type ValidationStatus = "valid" | "invalid" | "unvalidated";

export interface EntityMatch {
  type: EntityType;
  confidence: number;
}

export interface RoutingMetadata {
  providers: string[];
}

export interface Entity {
  type: EntityType;
  value: string;
  normalized_value: string;
  confidence: number;
  validation: ValidationStatus;
  possible_matches: EntityMatch[];
  routing: RoutingMetadata;
}

export interface DetectResponse {
  search_id: string;
  entity: Entity;
}

// --- intelligence (provider results) ---

export type ResultStatus =
  | "ok"
  | "not_found"
  | "unsupported"
  | "partial"
  | "error"
  | "timeout"
  | "rate_limited"
  | "unauthorized";

export type ReputationLevel =
  | "unknown"
  | "benign"
  | "likely_benign"
  | "suspicious"
  | "likely_malicious"
  | "malicious";

export interface Reputation {
  level: ReputationLevel;
  score: number | null;
  malicious_count: number | null;
  total_count: number | null;
  summary: string | null;
}

export interface Evidence {
  type: string;
  summary: string;
  value: string | null;
  confidence: number | null;
  observed_at: string | null;
  data: Record<string, unknown>;
}

export interface Relationship {
  relationship: string;
  target_type: string;
  target_value: string;
  confidence: number | null;
  description: string | null;
}

export interface Reference {
  title: string;
  url: string;
  description: string | null;
}

export interface ResultError {
  message: string;
  retryable: boolean;
  detail: string | null;
}

// Aggregated across all providers; the client never sees per-provider payloads.

export interface ProviderSummary {
  provider: string;
  provider_display_name: string | null;
  status: ResultStatus;
  reputation: Reputation | null;
  error: ResultError | null;
}

export interface AttributedEvidence {
  evidence: Evidence;
  sources: string[];
}

export interface AttributedRelationship {
  relationship: Relationship;
  sources: string[];
}

export interface AttributedReference {
  reference: Reference;
  sources: string[];
}

export interface AggregatedResult {
  entity_type: EntityType;
  entity_value: string;
  providers: ProviderSummary[];
  evidence: AttributedEvidence[];
  relationships: AttributedRelationship[];
  references: AttributedReference[];
  tags: string[];
  metadata: Record<string, unknown>;
  agreement?: {
    malicious: number; suspicious: number; benign: number; unknown: number;
    no_data: number; failures: number; conflicted: boolean;
  };
}

// --- reasoning (Investigation Intelligence Engine) ---
//
// The deterministic engine's output. The UI is a pure consumer: it never
// recalculates severity, confidence, or priority — every value shown is taken
// verbatim from these models. Severity and posture are ordinal integers (0–4).

export type ConfidenceBand = "insufficient" | "low" | "moderate" | "high" | "very_high";

export interface ConfidenceFactor {
  name: string;
  contribution: number;
  detail: string;
}

export interface Confidence {
  score: number;
  band: ConfidenceBand;
  contested: boolean;
  factors: ConfidenceFactor[];
}

export type EvidencePolarity = "supporting" | "contradicting" | "contextual";

export interface WeightedEvidence {
  evidence: AttributedEvidence;
  weight: number;
  polarity: EvidencePolarity;
  dimension: string;
}

export type RecommendationCategory =
  | "containment"
  | "investigation"
  | "remediation"
  | "forensics";

export interface Recommendation {
  action: string;
  category: RecommendationCategory;
  priority: number;
  target_type: EntityType;
  target_value: string;
  rationale: string;
  rule_id: string;
  finding_ids: string[];
}

export interface Finding {
  id: string;
  title: string;
  categories: string[];
  subject_type: EntityType;
  subject_value: string;
  severity: number;
  confidence: Confidence;
  priority: number;
  evidence: WeightedEvidence[];
  relationships: AttributedRelationship[];
  sources: string[];
  rationale: string;
  rule_ids: string[];
  recommendations: Recommendation[];
}

export interface InvestigationSummary {
  entity_type: EntityType;
  entity_value: string;
  posture: number;
  overall_confidence: Confidence;
  categories: string[];
  findings: Finding[];
  recommendations: Recommendation[];
  engine_version: string;
  generated_at: string;
}

export interface InvestigationExposureFinding {
  provider: string;
  provider_display_name: string | null;
  entity_type: EntityType;
  entity_value: string;
  status: string;
  error: { message: string; retryable: boolean; detail: string | null } | null;
  category: string | null;
  summary: string;
  evidence: { type: string; summary: string; value: string | null; observed_at: string | null; data: Record<string, unknown> }[];
  assets: { asset_type: string; value: string; first_seen: string | null; last_seen: string | null; attributes: Record<string, unknown> }[];
  references: { title: string; url: string; description: string | null }[];
  fetched_at: string | null;
}

export interface InvestigationExposureSummary {
  entity_type: EntityType;
  entity_value: string;
  findings: InvestigationExposureFinding[];
  references: { title: string; url: string; description: string | null }[];
  statistics: { providers_queried: number; providers_ok: number; total_findings: number; total_assets: number; categories: string[] };
  metadata: { entity_type: EntityType; entity_value: string; generated_at: string; framework_version: string };
}

export interface InvestigationResponse {
  investigation_id: string;
  entity: Entity;
  threat_intelligence: AggregatedResult;
  knowledge: AggregatedResult;
  investigation_summary: InvestigationSummary;
  exposure: ExposureSummary | null;
  correlation: CorrelationSummary | null;
  identity: {
    entity_type: EntityType;
    entity_value: string;
    findings: { provider: string; status: string; summary: string; evidence: unknown[]; assets: unknown[] }[];
    statistics: { providers_queried: number; providers_ok: number; total_findings: number; total_assets: number; categories: string[] };
  } | null;
  scan_mode: ScanMode;
  routed_providers: string[];
  skipped_unconfigured?: string[];
  provider_attempts?: Record<string, number> | null;
  quota_at_scan?: Record<string, number>;
  new_requests?: number | null;
  cache: InvestigationCacheMetadata;
}

export type ScanMode = "fast" | "standard" | "full";

export interface InvestigationCacheMetadata {
  status: "hit" | "miss" | "refreshed" | "bypassed";
  cached_at: string | null;
  expires_at: string | null;
  age_seconds: number | null;
}

export interface InvestigationOptions {
  scanMode?: ScanMode;
  excludedProviders?: string[];
  refresh?: boolean;
}

export interface BatchInvestigationItem {
  entity: Entity;
  status: BatchItemStatus;
  investigation: InvestigationResponse | null;
  error: string | null;
  error_code: string | null;
  retryable: boolean;
}

export type BatchItemStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface BatchPreviewResponse {
  entities: Entity[];
  supported: number;
  duplicates: number;
  invalid: number;
  estimated_ti_requests: number;
  requires_confirmation: boolean;
  quota_warning: string | null;
  single_entity: Entity | null;
  cached_items: number;
  estimated_uncached_calls: number;
  scan_mode: ScanMode;
  quota_warnings: string[];
}

export interface BatchInvestigationResponse {
  items: BatchInvestigationItem[];
  total: number;
}

/** Classify a query into a normalized entity (detection only). */
export function detect(query: string, signal?: AbortSignal): Promise<DetectResponse> {
  return postQuery<DetectResponse>("/detect", query, signal);
}

/** Detect an entity and run TI + reference providers concurrently. */
export function investigate(
  query: string,
  signal?: AbortSignal,
  options: InvestigationOptions = {},
): Promise<InvestigationResponse> {
  return post<InvestigationResponse>("/investigate", {
    query,
    scan_mode: options.scanMode ?? "standard",
    excluded_providers: options.excludedProviders ?? [],
    refresh: options.refresh ?? false,
  }, signal);
}

/** Extract supported IOCs from free-form text and investigate each one. */
export function investigateBatch(query: string, signal?: AbortSignal): Promise<BatchInvestigationResponse> {
  return post<BatchInvestigationResponse>("/investigate/batch", { query }, signal);
}

/** Extract and estimate a batch without consuming provider quota. */
export function previewInvestigationBatch(
  query: string,
  signal?: AbortSignal,
  options: InvestigationOptions = {},
): Promise<BatchPreviewResponse> {
  return post<BatchPreviewResponse>("/investigate/batch/preview", {
    query,
    scan_mode: options.scanMode ?? "standard",
    excluded_providers: options.excludedProviders ?? [],
    refresh: options.refresh ?? false,
  }, signal);
}
