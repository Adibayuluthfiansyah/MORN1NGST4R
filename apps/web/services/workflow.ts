/**
 * Typed M24 workflow API client built over the P-43 generated OpenAPI client.
 * Connects the complete browser workflow (programs, targets, scope, assessments,
 * target validations, offline recon preview, asset promotion, evidence integrity,
 * findings, M22b stored-response review, M23 AI recommendations, human
 * verification, and Markdown report export) to the same-origin Go API routes.
 */

import { createApiClient } from "./api-client";
import { parseApiFailure } from "./auth";

export interface ProgramView {
  id: string;
  name: string;
  description?: string;
  status: string;
  rulesVersionId?: string;
  createdAt: string;
}

export interface TargetView {
  id: string;
  programId: string;
  kind: string;
  canonicalValue: string;
  displayValue: string;
  createdAt: string;
}

export interface InventorySourceView {
  available: boolean;
  programId?: string;
  reason?: string;
  content?: string;
}

export interface ScopeVersionView {
  id: string;
  programId: string;
  versionNo: number;
  rulesVersionId: string;
  reason: string;
  createdAt: string;
}

export interface AssessmentView {
  id: string;
  programId: string;
  name: string;
  description?: string;
  status: string;
  currentValidationId?: string;
  validationCurrent: boolean;
  targetCount: number;
  evidenceCount: number;
  findingCount: number;
  reportCount: number;
  version: number;
  createdAt: string;
}

export interface AssetView {
  id: string;
  programId: string;
  kind: string;
  canonicalValue: string;
  scopeDecision: string;
  origin: string;
  lastSeenAt: string;
}

export interface EvidenceSummary {
  id: string;
  kind: string;
  integrityState: string;
  sha256: string;
  sizeBytes: number;
  capturedAt: string;
}

export interface FindingView {
  id: string;
  programId: string;
  assessmentId: string;
  title: string;
  vulnerabilityClass: string;
  assetId?: string;
  parameterName?: string;
  description?: string;
  origin: string;
  status: string;
  verificationId?: string;
  reportStatus: string;
  version: number;
  createdAt: string;
}

export interface FindingValidationView {
  id: string;
  findingId: string;
  kind: string;
  result: string;
  isRecommendation: boolean;
  origin: string;
  notes?: string;
  createdAt: string;
}

export interface AIProviderView {
  id: string;
  label: string;
  adapter: string;
  endpoint: string;
  model: string;
  locality: string;
  disclosure: string;
  enabled: boolean;
}

export interface AIOutputView {
  id: string;
  assessmentId: string;
  providerId: string;
  kind: string;
  origin: string;
  isRecommendation: boolean;
  summary: string;
  recommendedAction: string;
  evidenceIds?: string[];
  createdAt: string;
}

export interface ReportMemberSummary {
  findingId: string;
  section: string;
  findingStatusAtInclusion: string;
}

export interface ReportSummary {
  id: string;
  assessmentId: string;
  title: string;
  state: string;
  format: string;
  sha256: string | null;
  sizeBytes: number;
  createdAt: string;
  finalizedAt: string | null;
  findings: ReportMemberSummary[];
}

export interface OfflineSubdomainPreview {
  rootDomain: string;
  valid: string[];
  duplicates: number;
  duplicateLines: string[];
  errors: Array<{ line: number; raw: string; reason: string }>;
}

export interface WorkflowResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  errorCode?: string;
  errorMessage?: string;
}

export function capDisplay(value: string, maxLen = 160): string {
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, "");
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 3)}...`;
}

/**
 * The single root-domain normalization used by preview, discover, and save so
 * that surrounding whitespace, casing, and one trailing dot never change which
 * domain a prepared list is validated or saved against.
 */
export function normalizeRootDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

/**
 * Pure client-side preview matching M11 PreviewSubdomainImport rules: validates
 * hostname syntax, enforces root-domain suffix, deduplicates, and reports per-line
 * errors before any server import occurs.
 */
export function previewOfflineSubdomains(rootDomain: string, rawText: string): OfflineSubdomainPreview {
  const root = normalizeRootDomain(rootDomain);
  const hostRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
  const valid: string[] = [];
  const duplicateLines: string[] = [];
  const errors: Array<{ line: number; raw: string; reason: string }> = [];
  const seen = new Set<string>();
  let duplicates = 0;

  if (!root || !hostRe.test(root)) {
    return {
      rootDomain: root,
      valid,
      duplicates,
      duplicateLines,
      errors: [{ line: 0, raw: rootDomain, reason: "Enter a valid root domain first." }],
    };
  }

  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  lines.forEach((raw, idx) => {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const lower = trimmed.toLowerCase().replace(/\.$/, "");
    if (!hostRe.test(lower)) {
      errors.push({ line: idx + 1, raw: capDisplay(trimmed, 80), reason: "Invalid hostname syntax" });
      return;
    }
    if (!lower.endsWith(`.${root}`)) {
      errors.push({ line: idx + 1, raw: capDisplay(trimmed, 80), reason: `Outside root domain ${root}` });
      return;
    }
    if (seen.has(lower)) {
      duplicates++;
      duplicateLines.push(capDisplay(trimmed, 80));
      return;
    }
    seen.add(lower);
    valid.push(lower);
  });

  return { rootDomain: root, valid, duplicates, duplicateLines, errors };
}

function failResult<T>(status: number, err?: unknown): WorkflowResult<T> {
  const parsed = parseApiFailure(status, err);
  return {
    ok: false,
    status,
    errorCode: parsed.code,
    errorMessage: parsed.message,
  };
}

async function fetchJSON<T>(
  url: string,
  method: "GET" | "POST" | "PUT",
  csrfToken?: string,
  body?: unknown,
): Promise<WorkflowResult<T>> {
  try {
    const headers: Record<string, string> = {};
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(url, {
      method,
      credentials: "same-origin",
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    if (!response.ok) {
      return failResult(response.status, payload);
    }
    return { ok: true, status: response.status, data: payload as T };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function listPrograms(): Promise<WorkflowResult<ProgramView[]>> {
  const res = await fetchJSON<{ items?: ProgramView[] }>("/api/v1/programs", "GET");
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function createProgram(
  input: { name: string; description: string; referenceUrl: string; rulesText: string },
  csrfToken: string,
): Promise<WorkflowResult<ProgramView>> {
  return fetchJSON<ProgramView>("/api/v1/programs", "POST", csrfToken, input);
}

export async function listTargets(programId: string): Promise<WorkflowResult<TargetView[]>> {
  const res = await fetchJSON<{ items?: TargetView[] }>(`/api/v1/programs/${encodeURIComponent(programId)}/targets`, "GET");
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function createTarget(
  programId: string,
  input: { kind: string; value: string },
  csrfToken: string,
): Promise<WorkflowResult<TargetView>> {
  return fetchJSON<TargetView>(`/api/v1/programs/${encodeURIComponent(programId)}/targets`, "POST", csrfToken, input);
}

export async function listScopeVersions(programId: string): Promise<WorkflowResult<ScopeVersionView[]>> {
  const res = await fetchJSON<{ items?: ScopeVersionView[] }>(
    `/api/v1/programs/${encodeURIComponent(programId)}/scope-versions`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function publishScopeVersion(
  programId: string,
  input: { rulesVersionId?: string; rules: Array<{ kind: string; exclude: boolean; value: string; ports: string }>; reason: string },
  csrfToken: string,
): Promise<WorkflowResult<ScopeVersionView>> {
  return fetchJSON<ScopeVersionView>(
    `/api/v1/programs/${encodeURIComponent(programId)}/scope-versions`,
    "POST",
    csrfToken,
    input,
  );
}

export async function listAssessments(programId: string): Promise<WorkflowResult<AssessmentView[]>> {
  const res = await fetchJSON<{ items?: AssessmentView[] }>(
    `/api/v1/programs/${encodeURIComponent(programId)}/assessments`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function createAssessment(
  programId: string,
  input: { name: string; description: string; targetIds: string[] },
  csrfToken: string,
): Promise<WorkflowResult<AssessmentView>> {
  return fetchJSON<AssessmentView>(
    `/api/v1/programs/${encodeURIComponent(programId)}/assessments`,
    "POST",
    csrfToken,
    input,
  );
}

export async function recordTargetValidation(
  assessmentId: string,
  input: { attestationKind: string; port: number },
  csrfToken: string,
): Promise<WorkflowResult<{ id: string; status: string }>> {
  return fetchJSON<{ id: string; status: string }>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/target-validations`,
    "POST",
    csrfToken,
    input,
  );
}

export async function transitionAssessment(
  assessmentId: string,
  action: "ready" | "start" | "pause" | "resume" | "complete" | "cancel",
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<AssessmentView>> {
  return fetchJSON<AssessmentView>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/${action}`,
    "POST",
    csrfToken,
    { reason },
  );
}

export async function listAssets(programId: string): Promise<WorkflowResult<AssetView[]>> {
  const res = await fetchJSON<{ items?: AssetView[] }>(`/api/v1/programs/${encodeURIComponent(programId)}/assets`, "GET");
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function promoteAsset(
  assetId: string,
  assessmentId: string,
  csrfToken: string,
): Promise<WorkflowResult<AssetView>> {
  return fetchJSON<AssetView>(`/api/v1/assets/${encodeURIComponent(assetId)}/promote`, "POST", csrfToken, {
    assessmentId,
  });
}

export async function listFindings(assessmentId: string): Promise<WorkflowResult<FindingView[]>> {
  const res = await fetchJSON<{ items?: FindingView[] }>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/findings`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function createFinding(
  assessmentId: string,
  input: { title: string; vulnerabilityClass: string; canonicalTarget: string; parameterName?: string; description?: string; evidenceId?: string },
  csrfToken: string,
): Promise<WorkflowResult<FindingView>> {
  return fetchJSON<FindingView>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/findings`,
    "POST",
    csrfToken,
    input,
  );
}

export async function submitFindingForReview(
  findingId: string,
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<FindingView>> {
  return fetchJSON<FindingView>(
    `/api/v1/findings/${encodeURIComponent(findingId)}/submit-for-review`,
    "POST",
    csrfToken,
    { reason },
  );
}

export async function reviewFindingOutcome(
  findingId: string,
  outcome: "awaiting_human_verification" | "inconclusive" | "false_positive" | "not_reproducible",
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<FindingView>> {
  return fetchJSON<FindingView>(
    `/api/v1/findings/${encodeURIComponent(findingId)}/review-outcome`,
    "POST",
    csrfToken,
    { outcome, reason },
  );
}

export async function listFindingValidations(findingId: string): Promise<WorkflowResult<FindingValidationView[]>> {
  const res = await fetchJSON<{ items?: FindingValidationView[] }>(
    `/api/v1/findings/${encodeURIComponent(findingId)}/validations`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function recordFindingValidation(
  findingId: string,
  input: { kind: string; result?: string; notes: string; evidenceIds: string[]; expectedMarker?: string },
  csrfToken: string,
): Promise<WorkflowResult<FindingValidationView>> {
  return fetchJSON<FindingValidationView>(
    `/api/v1/findings/${encodeURIComponent(findingId)}/validations`,
    "POST",
    csrfToken,
    input,
  );
}

export async function verifyFinding(
  findingId: string,
  input: { validationId: string; evidenceIds: string[]; notes: string },
  csrfToken: string,
): Promise<WorkflowResult<FindingView>> {
  return fetchJSON<FindingView>(`/api/v1/findings/${encodeURIComponent(findingId)}/verify`, "POST", csrfToken, input);
}

export async function listAIProviders(programId: string): Promise<WorkflowResult<AIProviderView[]>> {
  const res = await fetchJSON<{ items?: AIProviderView[] }>(
    `/api/v1/ai-providers?programId=${encodeURIComponent(programId)}`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function listAIOutputs(assessmentId: string): Promise<WorkflowResult<AIOutputView[]>> {
  const res = await fetchJSON<{ items?: AIOutputView[] }>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/ai-outputs`,
    "GET",
  );
  return res.ok ? { ...res, data: res.data?.items ?? [] } : { ...res, data: undefined };
}

export async function captureWorkflowEvidence(assessmentId: string, content: string, csrfToken: string) {
  const res = await createApiClient().POST("/assessments/{assessmentId}/evidence", {
    params: { path: { assessmentId } },
    headers: { "X-CSRF-Token": csrfToken },
    body: { content },
  }).catch(() => null);
  if (!res) return failResult<EvidenceSummary>(0);
  if (res.error || !res.data) return failResult<EvidenceSummary>(res.response.status, res.error);
  return { ok: true, status: res.response.status, data: res.data };
}

export async function importWorkflowObservations(
  assessmentId: string, rootDomain: string, hosts: string[], csrfToken: string,
) {
  const res = await createApiClient().POST("/assessments/{assessmentId}/observations/import", {
    params: { path: { assessmentId } },
    headers: { "X-CSRF-Token": csrfToken },
    body: { rootDomain, hosts },
  }).catch(() => null);
  if (!res) return failResult<{ observations: number }>(0);
  if (res.error || !res.data) return failResult<{ observations: number }>(res.response.status, res.error);
  return { ok: true, status: res.response.status, data: res.data };
}

export async function readInventorySource(assessmentId: string): Promise<WorkflowResult<InventorySourceView>> {
  return fetchJSON<InventorySourceView>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/inventory-source`,
    "GET",
  );
}

export async function listAssessmentEvidence(assessmentId: string): Promise<WorkflowResult<EvidenceSummary[]>> {
  try {
    const res = await createApiClient().GET("/assessments/{assessmentId}/evidence", {
      params: { path: { assessmentId } },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const rawItems = (res.data as { items?: Array<Record<string, unknown>> }).items ?? [];
    const items: EvidenceSummary[] = rawItems.map((it) => ({
      id: String(it.id ?? ""),
      kind: String(it.kind ?? ""),
      integrityState: String(it.integrityState ?? it.integrity_state ?? "unchecked"),
      sha256: String(it.sha256 ?? ""),
      sizeBytes: Number(it.sizeBytes ?? it.size_bytes ?? 0),
      capturedAt: String(it.capturedAt ?? it.captured_at ?? ""),
    }));
    return { ok: true, status: res.response.status, data: items };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function runEvidenceIntegrityCheck(
  evidenceId: string,
  csrfToken: string,
): Promise<WorkflowResult<{ id: string; result: string }>> {
  try {
    const res = await createApiClient().POST("/evidence/{evidenceId}/integrity-checks", {
      params: { path: { evidenceId } },
      headers: { "X-CSRF-Token": csrfToken },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const d = res.data as Record<string, unknown>;
    return {
      ok: true,
      status: res.response.status,
      data: { id: String(d.id ?? ""), result: String(d.result ?? "") },
    };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function listAssessmentReports(assessmentId: string): Promise<WorkflowResult<ReportSummary[]>> {
  try {
    const res = await createApiClient().GET("/assessments/{assessmentId}/reports", {
      params: { path: { assessmentId } },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const rawItems = (res.data as { items?: ReportSummary[] }).items ?? [];
    return { ok: true, status: res.response.status, data: rawItems };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function createDraftReport(
  assessmentId: string,
  title: string,
  idempotencyKey: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/assessments/{assessmentId}/reports", {
      params: { path: { assessmentId }, header: { "Idempotency-Key": idempotencyKey } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { title } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function generateReport(
  reportId: string,
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/reports/{reportId}/generate", {
      params: { path: { reportId } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { reason } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function finalizeReport(
  reportId: string,
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/reports/{reportId}/finalize", {
      params: { path: { reportId } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { reason } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function exportReportMarkdown(reportId: string): Promise<WorkflowResult<string>> {
  try {
    const response = await fetch(`/api/v1/reports/${encodeURIComponent(reportId)}/content`, {
      method: "GET",
      credentials: "same-origin",
    });
    if (!response.ok) {
      return { ok: false, status: response.status, errorCode: "export_failed", errorMessage: "Report export failed." };
    }
    const text = await response.text();
    return { ok: true, status: response.status, data: text };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}
