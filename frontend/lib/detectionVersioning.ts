import type { DetectionArtifact } from "./api";

export interface DetectionVersionSnapshot {
  version: number;
  artifact_id: string;
  content: string;
  changed_fields: string[];
  mapping_version: string;
  engine_version: string;
  created_at: string;
  reviewer: string | null;
  approved: boolean;
  severity?: number;
  mapping_profile?: string;
  review_status?: string;
  review_note?: string;
  excluded?: boolean;
}

const HISTORY_KEY = "version_history";

function changedFields(previous: DetectionArtifact, current: DetectionArtifact): string[] {
  const fields = ["content", "title", "description", "severity", "category", "metadata", "review_status", "review_note"] as const;
  return fields.filter((field) => JSON.stringify(previous[field]) !== JSON.stringify(current[field]));
}

export function readDetectionVersions(artifact: DetectionArtifact): DetectionVersionSnapshot[] {
  try {
    const value = JSON.parse(artifact.metadata?.[HISTORY_KEY] ?? "[]") as DetectionVersionSnapshot[];
    return Array.isArray(value) ? value.filter((item) => item && Number.isSafeInteger(item.version) && item.version > 0 &&
      typeof item.content === "string" && Array.isArray(item.changed_fields) &&
      item.changed_fields.every(field => typeof field === "string") &&
      ["review_note", "review_status", "mapping_profile", "mapping_version", "engine_version", "reviewer", "created_at"]
        .every(key => typeof item[key as keyof DetectionVersionSnapshot] === "string" || item[key as keyof DetectionVersionSnapshot] == null)) : [];
  } catch { return []; }
}

export function withDetectionVersion(previous: DetectionArtifact, current: DetectionArtifact, reviewer: string | null = "local-analyst"): DetectionArtifact {
  if (previous.review_status === "approved") throw new Error("Approved rule is locked");
  const changed = changedFields(previous, current);
  if (changed.length === 0) return current;
  const history = readDetectionVersions(previous);
  function append(item: DetectionArtifact, fields: string[], baseline = false) {
    history.push({
      version: (history.at(-1)?.version ?? 0) + 1,
      artifact_id: item.id,
      content: item.content,
      changed_fields: fields,
      mapping_version: item.metadata?.mapping_version ?? "default",
      mapping_profile: item.metadata?.mapping_profile ?? "generic",
      engine_version: item.metadata?.engine_version ?? "unknown",
      created_at: baseline ? item.reviewed_at ?? "" : new Date().toISOString(),
      reviewer: baseline ? item.reviewed_by : reviewer,
      approved: item.review_status === "approved",
      severity: item.severity,
      review_status: item.review_status,
      review_note: item.review_note,
      excluded: item.metadata?.excluded === "true",
    });
  }
  if (!history.length) append(previous, ["content"], true);
  append(current, changed);
  return { ...current, metadata: { ...current.metadata, [HISTORY_KEY]: JSON.stringify(history) } };
}

export function versionHistoryExportName(artifact: DetectionArtifact, version: number): string {
  return `${(artifact.rule_id || artifact.id).replace(/[^a-zA-Z0-9_.-]+/g, "_")}.v${version}`;
}
