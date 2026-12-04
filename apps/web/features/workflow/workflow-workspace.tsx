"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { getSessionState, type SessionState } from "../../services/auth";
import {
  capDisplay,
  captureWorkflowEvidence,
  importWorkflowObservations,
  createAssessment,
  createDraftReport,
  createFinding,
  createProgram,
  createTarget,
  exportReportMarkdown,
  finalizeReport,
  generateReport,
  listAIOutputs,
  listAIProviders,
  listAssessmentEvidence,
  listAssessmentReports,
  listAssessments,
  listAssets,
  listFindings,
  listFindingValidations,
  listPrograms,
  listScopeVersions,
  listTargets,
  normalizeRootDomain,
  previewOfflineSubdomains,
  promoteAsset,
  readInventorySource,
  publishScopeVersion,
  recordFindingValidation,
  recordTargetValidation,
  reviewFindingOutcome,
  runEvidenceIntegrityCheck,
  submitFindingForReview,
  transitionAssessment,
  verifyFinding,
  type AIOutputView,
  type AIProviderView,
  type AssessmentView,
  type AssetView,
  type EvidenceSummary,
  type FindingValidationView,
  type FindingView,
  type OfflineSubdomainPreview,
  type ProgramView,
  type ReportSummary,
  type ScopeVersionView,
  type TargetView,
} from "../../services/workflow";

type StepId = "scope" | "assessment" | "recon" | "findings" | "reports";
type ReviewOutcome = "awaiting_human_verification" | "inconclusive" | "false_positive" | "not_reproducible";

const STEPS: { id: StepId; label: string }[] = [
  { id: "scope", label: "1. Program & Scope" },
  { id: "assessment", label: "2. Assessment" },
  { id: "recon", label: "3. Recon & Assets" },
  { id: "findings", label: "4. Findings & Review" },
  { id: "reports", label: "5. Report & Export" },
];

function makeIdempotencyKey(prefix: string): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return `${prefix}-${crypto.randomUUID()}`.slice(0, 60);
  }
  return `${prefix}-${Date.now()}-00000000`;
}

export function WorkflowWorkspace() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [step, setStep] = useState<StepId>("scope");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Domain state
  const [programs, setPrograms] = useState<ProgramView[]>([]);
  const [selectedProgramId, setSelectedProgramId] = useState("");
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [scopeVersions, setScopeVersions] = useState<ScopeVersionView[]>([]);
  const [assessments, setAssessments] = useState<AssessmentView[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState("");
  // The program the current assessment list was loaded for, plus its in-flight
  // state, so a new program cannot borrow the previous program's assessment.
  const [assessmentsProgramId, setAssessmentsProgramId] = useState("");
  const [assessmentsLoading, setAssessmentsLoading] = useState(false);
  const [assets, setAssets] = useState<AssetView[]>([]);
  const [assetDecisions, setAssetDecisions] = useState<Record<string, string>>({});
  const [evidenceItems, setEvidenceItems] = useState<EvidenceSummary[]>([]);
  const [findings, setFindings] = useState<FindingView[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [findingValidations, setFindingValidations] = useState<FindingValidationView[]>([]);
  const [selectedValidationId, setSelectedValidationId] = useState("");
  const [aiProviders, setAIProviders] = useState<AIProviderView[]>([]);
  const [aiOutputs, setAIOutputs] = useState<AIOutputView[]>([]);
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [selectedReportId, setSelectedReportId] = useState("");
  const [exportedMarkdown, setExportedMarkdown] = useState<string | null>(null);

  // Step 1 forms: Program, Target, Scope
  const [progName, setProgName] = useState("");
  const [progDesc, setProgDesc] = useState("");
  const [progRefUrl, setProgRefUrl] = useState("https://example.test/policy");
  const [progRulesText, setProgRulesText] = useState("Authorized scope only. No automated exploitation.");
  const [targetKind, setTargetKind] = useState("hostname");
  const [targetValue, setTargetValue] = useState("");
  const [scopePattern, setScopePattern] = useState("");
  const [scopePorts, setScopePorts] = useState("443");
  const [scopeReason, setScopeReason] = useState("Authorized program scope");

  // Step 2 forms: Assessment & Target Validation
  const [assessmentName, setAssessmentName] = useState("");
  const [assessmentDesc, setAssessmentDesc] = useState("Evidence-driven assessment");
  const [selectedTargetIds, setSelectedTargetIds] = useState<string[]>([]);
  const [valPort, setValPort] = useState("443");
  const [valAttestation, setValAttestation] = useState("standard");

  // Step 3 forms: Offline Recon Preview (M11) & Asset Promotion (M20)
  const [reconRootDomain, setReconRootDomain] = useState("example.test");
  const [reconRaw, setReconRaw] = useState("");
  const [reconPreview, setReconPreview] = useState<OfflineSubdomainPreview | null>(null);
  // The preview belongs to the program, assessment, and root it was made for.
  // Save refuses a preview whose context no longer matches the active selection.
  const [reconPreviewContext, setReconPreviewContext] = useState<{
    programId: string;
    assessmentId: string;
    rootDomain: string;
  } | null>(null);
  // Bumped whenever a preview input changes, so an in-flight file read cannot
  // publish a stale result after the assessment, domain, or list changes.
  const reconGeneration = useRef(0);
  // Bumped on every program-details request so a response for the program the
  // researcher already left cannot overwrite the active program's lists.
  const programDetailsGeneration = useRef(0);
  const reconContextRef = useRef({ programId: "", assessmentId: "", rootDomain: "" });
  reconContextRef.current = {
    programId: selectedProgramId,
    assessmentId: selectedAssessmentId,
    rootDomain: normalizeRootDomain(reconRootDomain),
  };

  function sameReconContext(
    a: { programId: string; assessmentId: string; rootDomain: string },
    b: { programId: string; assessmentId: string; rootDomain: string },
  ): boolean {
    return a.programId === b.programId && a.assessmentId === b.assessmentId && a.rootDomain === b.rootDomain;
  }

  function invalidateReconPreview() {
    reconGeneration.current += 1;
    setReconPreview(null);
    setReconPreviewContext(null);
  }

  // Step 4 forms: Finding, M22b Stored-Response Review, M23 AI Analysis
  const [findingTitle, setFindingTitle] = useState("");
  const [findingVulnClass, setFindingVulnClass] = useState("bola");
  const [findingCanonicalTarget, setFindingCanonicalTarget] = useState("");
  const [findingDesc, setFindingDesc] = useState("");
  const [reviewOutcome, setReviewOutcome] = useState<ReviewOutcome>("awaiting_human_verification");
  const [reviewNote, setReviewNote] = useState("Reviewed stored evidence");
  const [valKind, setValKind] = useState("manual_review");
  const [valResult, setValResult] = useState("inconclusive");
  const [expectedMarker, setExpectedMarker] = useState("");
  const [evidenceText, setEvidenceText] = useState("");
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>([]);
  const [valNotes, setValNotes] = useState("Reviewed stored HTTP response");

  // Step 5 forms: Report
  const [reportTitle, setReportTitle] = useState("Assessment Security Report");

  const loadPrograms = useCallback(async () => {
    const res = await listPrograms();
    if (!res.ok) {
      setError(res.errorMessage ?? "Failed to load programs.");
      return;
    }
    const list = res.data ?? [];
    setPrograms(list);
    setSelectedProgramId((cur) => (list.some((p) => p.id === cur) ? cur : (list[0]?.id ?? "")));
  }, []);

  const loadProgramDetails = useCallback(async (programId: string) => {
    const gen = ++programDetailsGeneration.current;
    setAssessmentsLoading(true);
    if (!programId) {
      setTargets([]);
      setScopeVersions([]);
      setAssessments([]);
      setAssessmentsProgramId("");
      setAssessmentsLoading(false);
      setAssets([]);
      setAIProviders([]);
      return;
    }
    const [tRes, sRes, aRes, astRes, provRes] = await Promise.all([
      listTargets(programId),
      listScopeVersions(programId),
      listAssessments(programId),
      listAssets(programId),
      listAIProviders(programId),
    ]);
    if (gen !== programDetailsGeneration.current) {
      // The active program changed while this request was in flight.
      return;
    }
    if (!tRes.ok) setError(tRes.errorMessage ?? "Failed to load targets.");
    if (!sRes.ok) setError(sRes.errorMessage ?? "Failed to load scope versions.");
    if (!aRes.ok) setError(aRes.errorMessage ?? "Failed to load assessments.");
    const tList = tRes.data ?? [];
    setTargets(tList);
    setSelectedTargetIds((cur) => cur.filter((id) => tList.some((t) => t.id === id)));
    setScopeVersions(sRes.data ?? []);
    const aList = aRes.data ?? [];
    setAssessments(aList);
    setAssessmentsProgramId(programId);
    setAssessmentsLoading(false);
    setSelectedAssessmentId((cur) => (aList.some((a) => a.id === cur) ? cur : (aList[0]?.id ?? "")));
    setAssets(astRes.data ?? []);
    const pList = provRes.data ?? [];
    setAIProviders(pList);
  }, []);

  const loadAssessmentDetails = useCallback(async (assessmentId: string) => {
    if (!assessmentId) {
      setEvidenceItems([]);
      setFindings([]);
      setReports([]);
      setAIOutputs([]);
      return;
    }
    const [evRes, fRes, repRes, aiRes] = await Promise.all([
      listAssessmentEvidence(assessmentId),
      listFindings(assessmentId),
      listAssessmentReports(assessmentId),
      listAIOutputs(assessmentId),
    ]);
    if (!evRes.ok) setError(evRes.errorMessage ?? "Failed to load evidence.");
    if (!fRes.ok) setError(fRes.errorMessage ?? "Failed to load findings.");
    if (!repRes.ok) setError(repRes.errorMessage ?? "Failed to load reports.");
    setEvidenceItems(evRes.data ?? []);
    const fList = fRes.data ?? [];
    setFindings(fList);
    setSelectedFindingId((cur) => (fList.some((f) => f.id === cur) ? cur : (fList[0]?.id ?? "")));
    const rList = repRes.data ?? [];
    setReports(rList);
    setSelectedReportId((cur) => (rList.some((r) => r.id === cur) ? cur : (rList[0]?.id ?? "")));
    setAIOutputs(aiRes.data ?? []);
  }, []);

  const loadFindingDetails = useCallback(async (findingId: string) => {
    if (!findingId) {
      setFindingValidations([]);
      setSelectedValidationId("");
      return;
    }
    const res = await listFindingValidations(findingId);
    if (res.ok) {
      const list = res.data ?? [];
      setFindingValidations(list);
      const eligible = list.filter((v) => !v.isRecommendation && v.result === "reproduced");
      setSelectedValidationId((cur) => (eligible.some((v) => v.id === cur) ? cur : (eligible[0]?.id ?? "")));
    }
  }, []);

  useEffect(() => {
    let active = true;
    void getSessionState()
      .then(async (data) => {
        if (!active) return;
        setSession(data);
        if (data.state === "authenticated") {
          await loadPrograms();
        }
      })
      .catch(() => {
        if (!active) return;
        setError("Unable to load session state.");
      });
    return () => {
      active = false;
    };
  }, [loadPrograms]);

  // A program change clears the previous assessment immediately. The list is
  // only usable once its own response arrives for the active program, so an
  // assessment from the program being left can never be discovered or saved.
  useEffect(() => {
    if (assessmentsProgramId === selectedProgramId) return;
    setAssessments([]);
    setSelectedAssessmentId("");
    setAssessmentsLoading(true);
  }, [selectedProgramId, assessmentsProgramId]);

  useEffect(() => {
    if (session?.state === "authenticated" && selectedProgramId) {
      void loadProgramDetails(selectedProgramId);
    }
  }, [session?.state, selectedProgramId, loadProgramDetails]);

  useEffect(() => {
    if (session?.state === "authenticated" && selectedAssessmentId) {
      void loadAssessmentDetails(selectedAssessmentId);
    }
  }, [session?.state, selectedAssessmentId, loadAssessmentDetails]);

  useEffect(() => {
    if (session?.state === "authenticated" && selectedFindingId) {
      void loadFindingDetails(selectedFindingId);
    }
  }, [session?.state, selectedFindingId, loadFindingDetails]);

  // A global Active Program or Active Assessment change invalidates any recon
  // preview, including one changed indirectly while program details reload.
  useEffect(() => {
    reconGeneration.current += 1;
    setReconPreview(null);
    setReconPreviewContext(null);
  }, [selectedProgramId, selectedAssessmentId]);

  function requireCSRF(): string | null {
    if (!session?.csrfToken) {
      setError("Authenticated session required for this action.");
      return null;
    }
    return session.csrfToken;
  }

  async function handleCreateProgram(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf) return;
    if (!progName.trim()) {
      setError("Program name is required.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await createProgram(
      {
        name: progName.trim(),
        description: progDesc.trim() || "Authorized assessment program",
        referenceUrl: progRefUrl.trim() || "https://example.test/policy",
        rulesText: progRulesText.trim() || "Authorized scope only.",
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to create program.");
      return;
    }
    setProgName("");
    setProgDesc("");
    setSelectedProgramId(res.data.id);
    setNotice(`Program "${capDisplay(res.data.name, 64)}" created.`);
    await loadPrograms();
  }

  async function handleCreateTarget(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedProgramId) {
      setError("Select or create a program first.");
      return;
    }
    if (!targetValue.trim()) {
      setError("Target value is required.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await createTarget(selectedProgramId, { kind: targetKind, value: targetValue.trim() }, csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to register target.");
      return;
    }
    setTargetValue("");
    setSelectedTargetIds((cur) => [...cur, res.data!.id]);
    setFindingCanonicalTarget(res.data.canonicalValue);
    setNotice(`Target "${capDisplay(res.data.displayValue || res.data.canonicalValue, 64)}" registered.`);
    await loadProgramDetails(selectedProgramId);
  }

  async function handlePublishScope(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedProgramId) {
      setError("Select a program first.");
      return;
    }
    if (!scopePattern.trim()) {
      setError("Enter at least one in-scope host or domain pattern.");
      return;
    }
    const rules = [
      {
        kind: scopePattern.includes("*") ? "wildcard_domain" : "domain",
        exclude: false,
        value: scopePattern.trim(),
        ports: scopePorts.trim() || "443",
      },
    ];
    setBusy(true);
    setError(null);
    setNotice(null);
    const selectedProgramObj = programs.find((p) => p.id === selectedProgramId);
    const res = await publishScopeVersion(
      selectedProgramId,
      {
        rulesVersionId: selectedProgramObj?.rulesVersionId,
        rules,
        reason: scopeReason.trim() || "Publish scope rules",
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to publish scope version.");
      return;
    }
    setNotice(`Scope version v${res.data.versionNo} published.`);
    await loadProgramDetails(selectedProgramId);
  }

  async function handleCreateAssessment(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedProgramId) {
      setError("Select a program first.");
      return;
    }
    const targetList = selectedTargetIds.length > 0 ? selectedTargetIds : targets.map((t) => t.id);
    if (!assessmentName.trim() || targetList.length === 0) {
      setError("Assessment name and at least one registered target are required.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await createAssessment(
      selectedProgramId,
      {
        name: assessmentName.trim(),
        description: assessmentDesc.trim(),
        targetIds: targetList,
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to create assessment.");
      return;
    }
    setAssessmentName("");
    setSelectedAssessmentId(res.data.id);
    setNotice(`Draft assessment "${capDisplay(res.data.name, 64)}" created.`);
    await loadProgramDetails(selectedProgramId);
  }

  async function handleRecordTargetValidation(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId) {
      setError("Select an assessment first.");
      return;
    }
    const portNum = Number.parseInt(valPort, 10);
    if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
      setError("Enter a valid port (1-65535).");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await recordTargetValidation(
      selectedAssessmentId,
      { attestationKind: valAttestation, port: portNum },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Target validation failed.");
      return;
    }
    setNotice(`Target validation recorded (${res.data.status}).`);
    await loadProgramDetails(selectedProgramId);
  }

  async function handleTransition(action: "ready" | "start" | "pause" | "resume" | "complete" | "cancel") {
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId) {
      setError("Select an assessment first.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await transitionAssessment(selectedAssessmentId, action, `Human researcher triggered ${action}`, csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? `Assessment transition (${action}) failed.`);
      return;
    }
    setNotice(`Assessment is now ${res.data.status}.`);
    await loadProgramDetails(selectedProgramId);
  }

  function handlePreviewRecon(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    reconGeneration.current += 1;
    const context = reconContextRef.current;
    const result = previewOfflineSubdomains(context.rootDomain, reconRaw);
    setReconPreview(result);
    setReconPreviewContext(context);
    setNotice(
      `Parsed ${result.valid.length} valid unique subdomain(s), ${result.duplicates} duplicate(s), and ${result.errors.length} line error(s).`,
    );
  }

  const MAX_RECON_FILE_BYTES = 256 * 1024;

  async function handleReconFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    reconGeneration.current += 1;
    const gen = reconGeneration.current;
    const context = reconContextRef.current;
    setReconPreview(null);
    setReconPreviewContext(null);
    if (file.size > MAX_RECON_FILE_BYTES) {
      setError(`Subdomain file is larger than ${MAX_RECON_FILE_BYTES / 1024} KiB.`);
      return;
    }
    let text: string;
    try {
      text = await file.text();
    } catch {
      setError("Could not read the selected file.");
      return;
    }
    if (gen !== reconGeneration.current || !sameReconContext(context, reconContextRef.current)) return;
    setError(null);
    setReconRaw(text);
    const result = previewOfflineSubdomains(context.rootDomain, text);
    setReconPreview(result);
    setReconPreviewContext(context);
    setNotice(
      `Loaded ${capDisplay(file.name, 64)}: ${result.valid.length} valid unique subdomain(s), ${result.duplicates} duplicate(s), and ${result.errors.length} line error(s).`,
    );
  }

  async function handlePromoteAsset(asset: AssetView) {
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId) {
      setError("Select an assessment before promoting an asset.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await promoteAsset(asset.id, selectedAssessmentId, csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Asset promotion denied or failed.");
      return;
    }
    const decision = res.data.scopeDecision;
    setAssetDecisions((cur) => ({ ...cur, [asset.id]: decision }));
    setNotice(`Asset "${capDisplay(asset.canonicalValue, 64)}" promotion evaluated (${decision}).`);
    await loadProgramDetails(selectedProgramId);
  }

  async function handleSaveEvidence(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId || !evidenceText.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await captureWorkflowEvidence(selectedAssessmentId, evidenceText, csrf);
    if (res.ok) {
      setEvidenceText("");
      await loadAssessmentDetails(selectedAssessmentId);
      setNotice("Evidence saved.");
    } else {
      setError(res.errorMessage ?? "Could not save evidence.");
    }
    setBusy(false);
  }

  async function handleDiscoverSource() {
    if (!canDiscover) {
      setError("Wait for the active program's assessment list before discovering from the prepared source.");
      return;
    }
    reconGeneration.current += 1;
    const gen = reconGeneration.current;
    const context = reconContextRef.current;
    setBusy(true);
    setError(null);
    setNotice(null);
    setReconPreview(null);
    setReconPreviewContext(null);
    const res = await readInventorySource(context.assessmentId);
    setBusy(false);
    if (gen !== reconGeneration.current || !sameReconContext(context, reconContextRef.current)) {
      // The program, assessment, or domain changed while the source was being
      // read. The response belongs to the old context and is dropped.
      return;
    }
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Could not read the prepared inventory source.");
      return;
    }
    if (!res.data.available || !res.data.content) {
      setError("No offline inventory source is prepared for this program. Paste lines or upload a file instead.");
      return;
    }
    setReconRaw(res.data.content);
    const result = previewOfflineSubdomains(context.rootDomain, res.data.content);
    setReconPreview(result);
    setReconPreviewContext(context);
    setNotice(
      `Discovered ${result.valid.length} valid unique subdomain(s) from the prepared source. Review, then save.`,
    );
  }

  async function handleSaveObservations() {
    const csrf = requireCSRF();
    const context = reconContextRef.current;
    if (!csrf || !canDiscover || !context.assessmentId || !reconPreview?.valid.length) return;
    if (
      !reconPreviewContext ||
      !sameReconContext(reconPreviewContext, context) ||
      reconPreview.rootDomain !== context.rootDomain
    ) {
      invalidateReconPreview();
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await importWorkflowObservations(
      reconPreviewContext.assessmentId,
      reconPreview.rootDomain,
      reconPreview.valid,
      csrf,
    );
    if (res.ok && res.data) {
      setReconPreview(null);
      setReconPreviewContext(null);
      // Do not reload a program the researcher already left while the save was
      // in flight; that response belongs to the old selection.
      if (reconContextRef.current.programId === reconPreviewContext.programId) {
        await loadProgramDetails(reconPreviewContext.programId);
      }
      setNotice(`Saved ${res.data.observations} observations.`);
    } else {
      setError(res.errorMessage ?? "Could not save observations.");
    }
    setBusy(false);
  }

  async function handleCheckIntegrity(evidenceId: string) {
    const csrf = requireCSRF();
    if (!csrf) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await runEvidenceIntegrityCheck(evidenceId, csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Integrity check failed.");
      return;
    }
    setNotice(`Integrity check recorded: ${capDisplay(res.data.result, 48)}.`);
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleCreateFinding(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId) {
      setError("Select an assessment first.");
      return;
    }
    if (!findingTitle.trim()) {
      setError("Finding title is required.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await createFinding(
      selectedAssessmentId,
      {
        title: findingTitle.trim(),
        vulnerabilityClass: findingVulnClass.trim() || "authorization",
        canonicalTarget: findingCanonicalTarget.trim(),
        description: findingDesc.trim() || undefined,
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to create finding.");
      return;
    }
    setFindingTitle("");
    setFindingDesc("");
    setSelectedFindingId(res.data.id);
    setNotice(`Finding "${capDisplay(res.data.title, 64)}" recorded as ${res.data.status}.`);
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleSubmitFindingReview() {
    const csrf = requireCSRF();
    if (!csrf || !selectedFindingId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await submitFindingForReview(selectedFindingId, "Submitted for human review", csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Submit for review failed.");
      return;
    }
    setNotice(`Finding status updated to ${res.data.status}.`);
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleSaveReviewOutcome(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedFindingId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await reviewFindingOutcome(selectedFindingId, reviewOutcome, reviewNote.trim(), csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to save review outcome.");
      return;
    }
    setNotice(`Review outcome saved: ${res.data.status}.`);
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleRecordFindingValidation(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedFindingId) return;
    if (valKind === "stored_response_review" && (!expectedMarker.trim() || selectedEvidenceIds.length !== 1)) {
      setError("Enter a marker and select one evidence item.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await recordFindingValidation(
      selectedFindingId,
      {
        kind: valKind === "stored_response_review" ? "automated_recommendation" : "manual_review",
        result: valKind === "stored_response_review" ? undefined : valResult,
        notes: valNotes.trim(),
        evidenceIds: selectedEvidenceIds,
        expectedMarker: valKind === "stored_response_review" ? expectedMarker.trim() : undefined,
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Validation record failed.");
      return;
    }
    if (!res.data.isRecommendation) setSelectedValidationId(res.data.id);
    setNotice(`Validation recorded (${res.data.result}).`);
    await loadFindingDetails(selectedFindingId);
  }

  async function handleVerifyFinding() {
    const csrf = requireCSRF();
    if (!csrf || !selectedFindingId) return;
    if (!selectedValidationId) {
      setError("Record or select a validation before marking Verified.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await verifyFinding(
      selectedFindingId,
      {
        validationId: selectedValidationId,
        evidenceIds: selectedEvidenceIds,
        notes: "Human researcher verified finding from intact evidence",
      },
      csrf,
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Human verification denied.");
      return;
    }
    setNotice("Finding marked Verified by human researcher.");
    await loadAssessmentDetails(selectedAssessmentId);
  }


  async function handleCreateReport(e: React.FormEvent) {
    e.preventDefault();
    const csrf = requireCSRF();
    if (!csrf || !selectedAssessmentId || !reportTitle.trim()) {
      setError("Select an assessment and enter a report title.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await createDraftReport(selectedAssessmentId, reportTitle.trim(), makeIdempotencyKey("rep"), csrf);
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to create draft report.");
      return;
    }
    setSelectedReportId(res.data.id);
    setNotice("Draft report created.");
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleGenerateReport() {
    const csrf = requireCSRF();
    if (!csrf || !selectedReportId) {
      setError("Select a draft report first.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await generateReport(selectedReportId, "Generate redacted Markdown report", csrf);
    setBusy(false);
    if (!res.ok) {
      setError(res.errorMessage ?? "Report generation failed.");
      return;
    }
    setNotice("Markdown report generated with redacted evidence provenance.");
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleFinalizeReport() {
    const csrf = requireCSRF();
    if (!csrf || !selectedReportId) {
      setError("Select a generated report first.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await finalizeReport(selectedReportId, "Human researcher finalized report", csrf);
    setBusy(false);
    if (!res.ok) {
      setError(res.errorMessage ?? "Report finalization failed.");
      return;
    }
    setNotice("Report finalized.");
    await loadAssessmentDetails(selectedAssessmentId);
  }

  async function handleExportReport(triggerDownload: boolean) {
    if (!selectedReportId) {
      setError("Select a report to export.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await exportReportMarkdown(selectedReportId);
    setBusy(false);
    if (!res.ok || res.data === undefined) {
      setError(res.errorMessage ?? "Report export failed.");
      return;
    }
    setExportedMarkdown(res.data);
    if (triggerDownload && typeof window !== "undefined" && typeof Blob !== "undefined") {
      const blob = new Blob([res.data], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `morningstar-report-${selectedReportId.slice(0, 8)}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice("Markdown report downloaded and audited.");
    } else {
      setNotice("Report preview loaded and audited.");
    }
  }

  const selectedProgram = programs.find((p) => p.id === selectedProgramId) ?? null;
  const selectedAssessment = assessments.find((a) => a.id === selectedAssessmentId) ?? null;
  const selectedFinding = findings.find((f) => f.id === selectedFindingId) ?? null;
  const selectedReport = reports.find((r) => r.id === selectedReportId) ?? null;
  const activeAssessmentMatchesProgram =
    selectedAssessment !== null && selectedAssessment.programId === selectedProgramId;
  const assessmentsReady =
    selectedProgramId !== "" && assessmentsProgramId === selectedProgramId && !assessmentsLoading;
  // Discover and Save are only enabled for an assessment that belongs to the
  // active program and whose own assessment list has finished loading.
  const canDiscover = assessmentsReady && activeAssessmentMatchesProgram;

  if (session && session.state !== "authenticated") {
    return (
      <main id="main-content" className="shell-main">
        <section className="panel" aria-labelledby="workflow-auth-title">
          <p className="panel-eyebrow">Assessment Workflow</p>
          <h1 id="workflow-auth-title" className="panel-title">
            Sign in required
          </h1>
          <p className="panel-subtitle">
            Authenticate with your researcher session to manage programs, assessments, evidence, and reports.
          </p>
          <div className="btn-row">
            <Link href="/login" className="btn btn--primary">
              Go to Sign In
            </Link>
          </div>
        </section>
      </main>
    );
  }

  return (
    <main id="main-content" className="shell-main">
      <section className="panel" aria-labelledby="workflow-title">
        <p className="panel-eyebrow">Assessment Operations</p>
        <h1 id="workflow-title" className="panel-title">
          Evidence-Driven Assessment Workflow
        </h1>
        <p className="panel-subtitle">
          Create programs, publish scope, validate targets, review stored evidence, inspect AI recommendations, and download redacted Markdown reports.
        </p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div role="status" className="alert alert--success">
            <span>{notice}</span>
          </div>
        )}

        <nav aria-label="Workflow steps" className="workflow-step-nav">
          {STEPS.map((s) => (
            <button
              key={s.id}
              type="button"
              className="workflow-step-btn"
              aria-current={step === s.id ? "step" : undefined}
              onClick={() => setStep(s.id)}
            >
              {s.label}
            </button>
          ))}
        </nav>

        <div className="workflow-grid">
          <div className="field">
            <label htmlFor="active-program-select" className="field-label">
              Active Program
            </label>
            <select
              id="active-program-select"
              className="field-input"
              value={selectedProgramId}
              onChange={(e) => {
                setSelectedProgramId(e.target.value);
                setAssessments([]);
                setSelectedAssessmentId("");
                setAssessmentsProgramId("");
                setAssessmentsLoading(true);
                invalidateReconPreview();
              }}
            >
              {programs.length === 0 ? (
                <option value="">No programs yet</option>
              ) : (
                programs.map((p) => (
                  <option key={p.id} value={p.id}>
                    {capDisplay(p.name, 64)} ({p.status})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="field">
            <label htmlFor="active-assessment-select" className="field-label">
              Active Assessment
            </label>
            <select
              id="active-assessment-select"
              className="field-input"
              value={selectedAssessmentId}
              onChange={(e) => {
                setSelectedAssessmentId(e.target.value);
                invalidateReconPreview();
              }}
            >
              {assessments.length === 0 ? (
                <option value="">No assessments for this program</option>
              ) : (
                assessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {capDisplay(a.name, 64)} ({a.status})
                  </option>
                ))
              )}
            </select>
          </div>
        </div>

        {/* STEP 1: PROGRAM, TARGETS & SCOPE */}
        {step === "scope" && (
          <div className="workflow-section-gap">
            <h2 className="section-heading">Create Program</h2>
            <form onSubmit={handleCreateProgram} className="form-stack">
              <div className="workflow-grid">
                <div className="field">
                  <label htmlFor="program-name" className="field-label">
                    Program Name
                  </label>
                  <input
                    id="program-name"
                    type="text"
                    className="field-input"
                    value={progName}
                    onChange={(e) => setProgName(e.target.value)}
                    placeholder="Acme Bug Bounty"
                  />
                </div>
                <div className="field">
                  <label htmlFor="program-desc" className="field-label">
                    Description
                  </label>
                  <input
                    id="program-desc"
                    type="text"
                    className="field-input"
                    value={progDesc}
                    onChange={(e) => setProgDesc(e.target.value)}
                    placeholder="Authorized external assessment"
                  />
                </div>
                <div className="field">
                  <label htmlFor="program-ref-url" className="field-label">
                    Policy Reference URL
                  </label>
                  <input
                    id="program-ref-url"
                    type="url"
                    className="field-input field-input--mono"
                    value={progRefUrl}
                    onChange={(e) => setProgRefUrl(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="program-rules-text" className="field-label">
                    Authorization Rules
                  </label>
                  <input
                    id="program-rules-text"
                    type="text"
                    className="field-input"
                    value={progRulesText}
                    onChange={(e) => setProgRulesText(e.target.value)}
                  />
                </div>
              </div>
              <div className="btn-row">
                <button type="submit" className="btn btn--primary" disabled={busy}>
                  Create Program
                </button>
              </div>
            </form>

            <hr className="workflow-divider" />

            <h2 className="section-heading">
              Targets {selectedProgram ? `for ${capDisplay(selectedProgram.name, 48)}` : ""}
            </h2>
            {!selectedProgram ? (
              <p className="workflow-empty">Create or select a program above before registering targets.</p>
            ) : (
              <>
                <form onSubmit={handleCreateTarget} className="form-stack">
                  <div className="workflow-grid">
                    <div className="field">
                      <label htmlFor="target-kind" className="field-label">
                        Kind
                      </label>
                      <select
                        id="target-kind"
                        className="field-input"
                        value={targetKind}
                        onChange={(e) => setTargetKind(e.target.value)}
                      >
                        <option value="hostname">hostname</option>
                        <option value="ip">ip</option>
                        <option value="cidr">cidr</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="target-value" className="field-label">
                        Target Value
                      </label>
                      <input
                        id="target-value"
                        type="text"
                        className="field-input field-input--mono"
                        value={targetValue}
                        onChange={(e) => setTargetValue(e.target.value)}
                        placeholder="app.example.test"
                      />
                    </div>
                  </div>
                  <div className="btn-row">
                    <button type="submit" className="btn btn--secondary" disabled={busy}>
                      Register Target
                    </button>
                  </div>
                </form>

                {targets.length === 0 ? (
                  <p className="workflow-empty workflow-section-gap">No targets registered for this program yet.</p>
                ) : (
                  <ul className="workflow-list">
                    {targets.map((t) => (
                      <li key={t.id} className="workflow-card">
                        <div className="workflow-card-head">
                          <strong>{capDisplay(t.displayValue || t.canonicalValue, 80)}</strong>
                          <span className="workflow-badge">{t.kind}</span>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}

                <hr className="workflow-divider" />

                <h2 className="section-heading">Scope Versions</h2>
                <form onSubmit={handlePublishScope} className="form-stack">
                  <div className="workflow-grid">
                    <div className="field">
                      <label htmlFor="scope-pattern" className="field-label">
                        In-Scope Pattern
                      </label>
                      <input
                        id="scope-pattern"
                        type="text"
                        className="field-input field-input--mono"
                        value={scopePattern}
                        onChange={(e) => setScopePattern(e.target.value)}
                        placeholder="app.example.test or *.example.test"
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="scope-ports" className="field-label">
                        Allowed Ports
                      </label>
                      <input
                        id="scope-ports"
                        type="text"
                        className="field-input field-input--mono"
                        value={scopePorts}
                        onChange={(e) => setScopePorts(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="scope-reason" className="field-label">
                        Version Reason
                      </label>
                      <input
                        id="scope-reason"
                        type="text"
                        className="field-input"
                        value={scopeReason}
                        onChange={(e) => setScopeReason(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="btn-row">
                    <button type="submit" className="btn btn--primary" disabled={busy}>
                      Publish Scope Version
                    </button>
                  </div>
                </form>

                {scopeVersions.length === 0 ? (
                  <p className="workflow-empty workflow-section-gap">No published scope versions yet.</p>
                ) : (
                  <ul className="workflow-list">
                    {scopeVersions.map((sv) => (
                      <li key={sv.id} className="workflow-card">
                        <div className="workflow-card-head">
                          <strong>Scope v{sv.versionNo}</strong>
                          <span className="workflow-badge workflow-badge--gold">published</span>
                        </div>
                        <p className="field-help">{capDisplay(sv.reason || "Published scope rules", 120)}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </div>
        )}

        {/* STEP 2: ASSESSMENTS & TARGET VALIDATION */}
        {step === "assessment" && (
          <div className="workflow-section-gap">
            <h2 className="section-heading">Create Draft Assessment</h2>
            {!selectedProgram || targets.length === 0 ? (
              <p className="workflow-empty">
                Register at least one target and publish a scope version in Step 1 before creating an assessment.
              </p>
            ) : (
              <form onSubmit={handleCreateAssessment} className="form-stack">
                <div className="workflow-grid">
                  <div className="field">
                    <label htmlFor="assessment-name" className="field-label">
                      Assessment Name
                    </label>
                    <input
                      id="assessment-name"
                      type="text"
                      className="field-input"
                      value={assessmentName}
                      onChange={(e) => setAssessmentName(e.target.value)}
                      placeholder="Q4 Web Application Review"
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="assessment-desc" className="field-label">
                      Description
                    </label>
                    <input
                      id="assessment-desc"
                      type="text"
                      className="field-input"
                      value={assessmentDesc}
                      onChange={(e) => setAssessmentDesc(e.target.value)}
                    />
                  </div>
                </div>
                <fieldset className="workflow-card">
                  <legend className="field-label">Select Targets</legend>
                  <div className="form-stack">
                    {targets.map((t) => {
                      const checked = selectedTargetIds.includes(t.id);
                      return (
                        <label key={t.id} className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedTargetIds((cur) => [...cur, t.id]);
                              } else {
                                setSelectedTargetIds((cur) => cur.filter((id) => id !== t.id));
                              }
                            }}
                          />
                          <span>
                            {capDisplay(t.displayValue || t.canonicalValue, 64)} ({t.kind})
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>
                <div className="btn-row">
                  <button type="submit" className="btn btn--primary" disabled={busy}>
                    Create Draft Assessment
                  </button>
                </div>
              </form>
            )}

            <hr className="workflow-divider" />

            <h2 className="section-heading">Assessment Lifecycle & Target Validation</h2>
            {!selectedAssessment ? (
              <p className="workflow-empty">Create or select an assessment to validate targets and manage lifecycle state.</p>
            ) : (
              <div className="form-stack">
                <div className="workflow-card workflow-card--selected">
                  <div className="workflow-card-head">
                    <strong>{capDisplay(selectedAssessment.name, 80)}</strong>
                    <span className="workflow-badge workflow-badge--gold">{selectedAssessment.status}</span>
                  </div>
                  <p className="field-help">
                    Targets: {selectedAssessment.targetCount} | Validation Current: {selectedAssessment.validationCurrent ? "yes" : "no"}
                  </p>
                  <div className="btn-row">
                    <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleTransition("ready")}>
                      Mark Ready
                    </button>
                    <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void handleTransition("start")}>
                      Start Assessment
                    </button>
                    <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleTransition("pause")}>
                      Pause
                    </button>
                    <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleTransition("resume")}>
                      Resume
                    </button>
                    <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleTransition("complete")}>
                      Complete
                    </button>
                    <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleTransition("cancel")}>
                      Cancel
                    </button>
                  </div>
                </div>

                <form onSubmit={handleRecordTargetValidation} className="workflow-card form-stack">
                  <h3 className="section-heading">Record Human Target Validation</h3>
                  <div className="workflow-grid">
                    <div className="field">
                      <label htmlFor="val-attestation" className="field-label">
                        Attestation Kind
                      </label>
                      <select
                        id="val-attestation"
                        className="field-input"
                        value={valAttestation}
                        onChange={(e) => setValAttestation(e.target.value)}
                      >
                        <option value="standard">standard</option>
                        <option value="lab">lab</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="val-port" className="field-label">
                        Port
                      </label>
                      <input
                        id="val-port"
                        type="text"
                        className="field-input field-input--mono"
                        value={valPort}
                        onChange={(e) => setValPort(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="btn-row">
                    <button type="submit" className="btn btn--primary" disabled={busy}>
                      Record Target Validation
                    </button>
                  </div>
                </form>
              </div>
            )}
          </div>
        )}

        {/* STEP 3: OFFLINE RECON PREVIEW (M11) & ASSET PROMOTION (M20) */}
        {step === "recon" && (
          <div className="workflow-section-gap">
            <h2 className="section-heading">Offline Recon Import Preview (M11)</h2>
            <p className="field-help">
              Import a subdomain list you already have: paste one host per line, or load a local text file. Lines are normalized, validated against the root domain, and deduplicated before anything is saved. The root domain itself is not a subdomain and is rejected. Saving writes observations to the selected assessment&apos;s program inventory.
            </p>
            <form onSubmit={handlePreviewRecon} className="form-stack workflow-section-gap">
              <div className="field">
                <label htmlFor="recon-assessment-select" className="field-label">
                  Recon Assessment
                </label>
                <select
                  id="recon-assessment-select"
                  className="field-input"
                  value={selectedAssessmentId}
                  onChange={(e) => {
                    setSelectedAssessmentId(e.target.value);
                    invalidateReconPreview();
                  }}
                >
                  {assessments.length === 0 ? (
                    <option value="">No assessments for this program yet</option>
                  ) : (
                    assessments.map((a) => (
                      <option key={a.id} value={a.id}>
                        {capDisplay(a.name, 64)} ({a.status})
                      </option>
                    ))
                  )}
                </select>
                <p className="field-help">
                  Saved observations land in this assessment&apos;s program inventory. The assessment must include the registered root hostname.
                </p>
              </div>
              <div className="field">
                <label htmlFor="recon-root-domain" className="field-label">
                  Root Domain
                </label>
                <input
                  id="recon-root-domain"
                  type="text"
                  className="field-input field-input--mono"
                  value={reconRootDomain}
                  onChange={(e) => {
                    const next = e.target.value;
                    if (normalizeRootDomain(next) !== normalizeRootDomain(reconRootDomain)) {
                      invalidateReconPreview();
                    }
                    setReconRootDomain(next);
                  }}
                  placeholder="example.test"
                />
              </div>
              <div className="field">
                <label htmlFor="recon-lines" className="field-label">
                  Subdomain List (one host per line)
                </label>
                <textarea
                  id="recon-lines"
                  className="workflow-textarea"
                  value={reconRaw}
                  onChange={(e) => {
                    setReconRaw(e.target.value);
                    invalidateReconPreview();
                  }}
                  placeholder={"api.example.test\nportal.example.test\nhttp://invalid-url"}
                />
              </div>
              <div className="field">
                <label htmlFor="recon-file" className="field-label">
                  Load Subdomain List From File
                </label>
                <input
                  id="recon-file"
                  type="file"
                  accept=".txt,text/plain"
                  className="field-input"
                  onChange={(e) => void handleReconFile(e)}
                />
                <p className="field-help">
                  A local text file, one host per line. It is read in your browser and only previewed until you save.
                </p>
              </div>
              <div className="btn-row">
                <button type="submit" className="btn btn--primary">
                  Preview Recon Lines
                </button>
                <button
                  type="button"
                  className="btn btn--secondary"
                  disabled={busy || !canDiscover}
                  onClick={() => void handleDiscoverSource()}
                >
                  Discover from Source
                </button>
              </div>
            </form>

            {reconPreview && (
              <div className="workflow-section-gap form-stack">
                <div className="workflow-card">
                  <div className="workflow-card-head">
                    <strong>Valid Deduplicated Observations ({reconPreview.valid.length})</strong>
                    <span className={`workflow-badge ${reconPreview.valid.length > 0 ? "workflow-badge--ok" : "workflow-badge--warn"}`}>
                      {reconPreview.valid.length > 0 ? "Ready for observation" : "Nothing to save"}
                    </span>
                  </div>
                  {reconPreview.valid.length === 0 ? (
                    <p className="field-help">No valid subdomain lines found.</p>
                  ) : (
                    <ul className="workflow-list">
                      {reconPreview.valid.map((host) => (
                        <li key={host} className="field-input--mono">
                          {host}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {reconPreview.duplicates > 0 && (
                  <div className="workflow-card">
                    <div className="workflow-card-head">
                      <strong>Duplicate Lines ({reconPreview.duplicates})</strong>
                      <span className="workflow-badge workflow-badge--warn">Deduplicated</span>
                    </div>
                    <ul className="workflow-list">
                      {reconPreview.duplicateLines.map((dup, idx) => (
                        <li key={`${idx}-${dup}`} className="field-input--mono">
                          {dup}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {reconPreview.errors.length > 0 && (
                  <div className="workflow-card">
                    <div className="workflow-card-head">
                      <strong>Per-Line Errors ({reconPreview.errors.length})</strong>
                      <span className="workflow-badge workflow-badge--warn">Rejected lines</span>
                    </div>
                    <ul className="workflow-list">
                      {reconPreview.errors.map((errItem) => (
                        <li key={`${errItem.line}-${errItem.raw}`}>
                          Line {errItem.line}: <code>{capDisplay(errItem.raw, 48)}</code> ({errItem.reason})
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            <hr className="workflow-divider" />

            {reconPreview && reconPreview.valid.length > 0 && (
              <button type="button" className="btn btn--secondary" disabled={busy || !canDiscover}
                onClick={() => void handleSaveObservations()}>Save Observations</button>
            )}

            <h2 className="section-heading">Program Asset Inventory & Promotion (M20)</h2>
            {assets.length === 0 ? (
              <p className="workflow-empty workflow-section-gap">No discovered assets recorded for this program yet.</p>
            ) : (
              <ul className="workflow-list">
                {assets.map((asset) => {
                  const decision = assetDecisions[asset.id] ?? asset.scopeDecision;
                  const canPromote = decision === "unevaluated" || decision.startsWith("denied:");
                  return (
                    <li key={asset.id} className="workflow-card">
                      <div className="workflow-card-head">
                        <strong>{capDisplay(asset.canonicalValue, 80)}</strong>
                        <span className="workflow-badge">{decision}</span>
                      </div>
                      <p className="field-help">
                        Kind: {asset.kind} | Origin: {asset.origin}
                      </p>
                      {canPromote && (
                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn--secondary"
                            disabled={busy}
                            onClick={() => void handlePromoteAsset(asset)}
                          >
                            Promote via Scope & AddressPolicy
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}

        {/* STEP 4: EVIDENCE, FINDINGS, M22b STORED-RESPONSE REVIEW, M23 AI & HUMAN VERIFY */}
        {step === "findings" && (
          <div className="workflow-section-gap">
            {!selectedAssessment ? (
              <p className="workflow-empty">Select an assessment in Step 2 to inspect evidence and findings.</p>
            ) : (
              <>
                <h2 className="section-heading">Stored Evidence ({evidenceItems.length})</h2>
                <p className="field-help">
                  Save a text artifact and check its integrity before citing it in a human review.
                </p>
                <form onSubmit={handleSaveEvidence} className="form-stack workflow-section-gap">
                  <label htmlFor="manual-evidence" className="field-label">Evidence text</label>
                  <textarea id="manual-evidence" className="field-input" value={evidenceText}
                    onChange={(e) => setEvidenceText(e.target.value)} maxLength={16384} required />
                  <button type="submit" className="btn btn--secondary" disabled={busy}>Save Evidence</button>
                </form>
                {evidenceItems.length === 0 ? (
                  <p className="workflow-empty workflow-section-gap">No evidence captured for this assessment yet.</p>
                ) : (
                  <ul className="workflow-list">
                    {evidenceItems.map((ev) => {
                      const checked = selectedEvidenceIds.includes(ev.id);
                      return (
                        <li key={ev.id} className="workflow-card">
                          <div className="workflow-card-head">
                            <label className="checkbox-row">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) => {
                                  if (e.target.checked) {
                                    setSelectedEvidenceIds((cur) => [...cur, ev.id]);
                                  } else {
                                    setSelectedEvidenceIds((cur) => cur.filter((id) => id !== ev.id));
                                  }
                                }}
                              />
                              <span>
                                {ev.kind} ({ev.sizeBytes} bytes)
                              </span>
                            </label>
                            <span className={`workflow-badge ${ev.integrityState === "ok" ? "workflow-badge--ok" : "workflow-badge--warn"}`}>
                              integrity: {ev.integrityState}
                            </span>
                          </div>
                          <p className="field-help">SHA-256: {capDisplay(ev.sha256, 32)}</p>
                          <div className="btn-row">
                            <button
                              type="button"
                              className="btn btn--secondary"
                              disabled={busy}
                              onClick={() => void handleCheckIntegrity(ev.id)}
                            >
                              Verify Integrity
                            </button>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}

                <hr className="workflow-divider" />

                <h2 className="section-heading">Create Candidate Finding</h2>
                <form onSubmit={handleCreateFinding} className="form-stack">
                  <div className="workflow-grid">
                    <div className="field">
                      <label htmlFor="finding-title" className="field-label">
                        Finding Title
                      </label>
                      <input
                        id="finding-title"
                        type="text"
                        className="field-input"
                        value={findingTitle}
                        onChange={(e) => setFindingTitle(e.target.value)}
                        placeholder="Missing object-level authorization on invoice export"
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="finding-class" className="field-label">
                        Vulnerability Class
                      </label>
                      <input
                        id="finding-class"
                        type="text"
                        className="field-input"
                        value={findingVulnClass}
                        onChange={(e) => setFindingVulnClass(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="finding-target" className="field-label">
                        Registered Target
                      </label>
                      <input
                        id="finding-target"
                        type="text"
                        className="field-input field-input--mono"
                        value={findingCanonicalTarget}
                        onChange={(e) => setFindingCanonicalTarget(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label htmlFor="finding-desc" className="field-label">
                      Description
                    </label>
                    <textarea
                      id="finding-desc"
                      className="workflow-textarea"
                      value={findingDesc}
                      onChange={(e) => setFindingDesc(e.target.value)}
                      placeholder="Describe the observed behavior and stored evidence."
                    />
                  </div>
                  <div className="btn-row">
                    <button type="submit" className="btn btn--primary" disabled={busy}>
                      Create Candidate Finding
                    </button>
                  </div>
                </form>

                <hr className="workflow-divider" />

                <h2 className="section-heading">Findings & Human Verification ({findings.length})</h2>
                {findings.length === 0 ? (
                  <p className="workflow-empty">No findings recorded for this assessment yet.</p>
                ) : (
                  <div className="form-stack">
                    <div className="field">
                      <label htmlFor="active-finding-select" className="field-label">
                        Select Finding to Review
                      </label>
                      <select
                        id="active-finding-select"
                        className="field-input"
                        value={selectedFindingId}
                        onChange={(e) => setSelectedFindingId(e.target.value)}
                      >
                        {findings.map((f) => (
                          <option key={f.id} value={f.id}>
                            [{f.vulnerabilityClass}] {capDisplay(f.title, 64)} ({f.status})
                          </option>
                        ))}
                      </select>
                    </div>

                    {selectedFinding && (
                      <div className="workflow-card workflow-card--selected form-stack">
                        <div className="workflow-card-head">
                          <strong>{capDisplay(selectedFinding.title, 80)}</strong>
                          <span className="workflow-badge workflow-badge--gold">{selectedFinding.status}</span>
                        </div>
                        {selectedFinding.description && (
                          <p className="field-help">{capDisplay(selectedFinding.description, 240)}</p>
                        )}

                        <div className="btn-row">
                          <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleSubmitFindingReview()}>
                            Submit for Review
                          </button>
                          <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void handleVerifyFinding()}>
                            Mark Verified (Human)
                          </button>
                        </div>

                        <form onSubmit={handleSaveReviewOutcome} className="form-stack workflow-section-gap">
                          <div className="workflow-grid">
                            <div className="field">
                              <label htmlFor="review-outcome" className="field-label">
                                Review Outcome
                              </label>
                              <select
                                id="review-outcome"
                                className="field-input"
                                value={reviewOutcome}
                                onChange={(e) => setReviewOutcome(e.target.value as ReviewOutcome)}
                              >
                                <option value="awaiting_human_verification">awaiting_human_verification</option>
                                <option value="inconclusive">inconclusive</option>
                                <option value="false_positive">false_positive</option>
                                <option value="not_reproducible">not_reproducible</option>
                              </select>
                            </div>
                            <div className="field">
                              <label htmlFor="review-note" className="field-label">
                                Review Note
                              </label>
                              <input
                                id="review-note"
                                type="text"
                                className="field-input"
                                value={reviewNote}
                                onChange={(e) => setReviewNote(e.target.value)}
                              />
                            </div>
                          </div>
                          <div className="btn-row">
                            <button type="submit" className="btn btn--secondary" disabled={busy}>
                              Save Review Outcome
                            </button>
                          </div>
                        </form>

                        <hr className="workflow-divider" />

                        <form onSubmit={handleRecordFindingValidation} className="form-stack">
                          <h3 className="section-heading">Stored-Response Review & Validation (M22b)</h3>
                          <p className="field-help">
                            Provide an Expected Marker with checked stored evidence to classify the stored response without resending any request. Synthetic evidence can never verify a finding.
                          </p>
                          <div className="workflow-grid">
                            <div className="field">
                              <label htmlFor="val-kind" className="field-label">
                                Validation Kind
                              </label>
                              <select
                                id="val-kind"
                                className="field-input"
                                value={valKind}
                                onChange={(e) => setValKind(e.target.value)}
                              >
                                <option value="manual_review">Manual review</option>
                                <option value="stored_response_review">Stored-response recommendation</option>
                              </select>
                            </div>
                            <div className="field">
                              <label htmlFor="val-result" className="field-label">
                                Manual Classification (when no marker)
                              </label>
                              <select
                                id="val-result"
                                className="field-input"
                                value={valResult}
                                disabled={valKind === "stored_response_review"}
                                onChange={(e) => setValResult(e.target.value)}
                              >
                                <option value="reproduced">Reproduced</option>
                                <option value="inconclusive">inconclusive</option>
                                <option value="not_reproduced">Not reproduced</option>
                              </select>
                            </div>
                            <div className="field">
                              <label htmlFor="expected-marker" className="field-label">
                                Expected Marker in Stored Response (M22b)
                              </label>
                              <input
                                id="expected-marker"
                                type="text"
                                className="field-input field-input--mono"
                                value={expectedMarker}
                                disabled={valKind !== "stored_response_review"}
                                onChange={(e) => setExpectedMarker(e.target.value)}
                                placeholder="Optional substring to check in stored evidence"
                              />
                            </div>
                          </div>
                          <div className="field">
                            <label htmlFor="val-notes" className="field-label">
                              Validation Notes
                            </label>
                            <input
                              id="val-notes"
                              type="text"
                              className="field-input"
                              value={valNotes}
                              onChange={(e) => setValNotes(e.target.value)}
                            />
                          </div>
                          <div className="btn-row">
                            <button type="submit" className="btn btn--secondary" disabled={busy}>
                              Record Validation
                            </button>
                          </div>
                        </form>

                        {findingValidations.length > 0 && (
                          <ul className="workflow-list">
                            {findingValidations.map((v) => (
                              <li key={v.id} className="workflow-card">
                                <div className="workflow-card-head">
                                  <strong>{v.kind}</strong>
                                  <span className="workflow-badge">{v.result}</span>
                                </div>
                                {v.notes && <p className="field-help">{capDisplay(v.notes, 160)}</p>}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                )}

                <hr className="workflow-divider" />

                <h2 className="section-heading">AI recommendations</h2>
                <p className="field-help">Provider analysis is currently unavailable in this workspace.</p>
                {aiProviders.length > 0 && (
                  <ul className="workflow-list">
                    {aiProviders.map((provider) => (
                      <li key={provider.id}>{capDisplay(provider.disclosure, 160)}</li>
                    ))}
                  </ul>
                )}

                {aiOutputs.length > 0 && (
                  <ul className="workflow-list">
                    {aiOutputs.map((out) => (
                      <li key={out.id} className="workflow-card">
                        <div className="workflow-card-head">
                          <strong>{capDisplay(out.kind, 48)}</strong>
                          <span className="workflow-badge workflow-badge--warn">
                            Recommendation | origin: {out.origin}
                          </span>
                        </div>
                        <p className="field-help">
                          Summary: {capDisplay(out.summary, 200)}
                        </p>
                        <p className="field-help">
                          Recommended action: {capDisplay(out.recommendedAction, 200)}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </div>
        )}

        {/* STEP 5: REPORT & EXPORT */}
        {step === "reports" && (
          <div className="workflow-section-gap">
            {!selectedAssessment ? (
              <p className="workflow-empty">Select an assessment in Step 2 to generate and download Markdown reports.</p>
            ) : (
              <>
                <h2 className="section-heading">Create Draft Report</h2>
                <form onSubmit={handleCreateReport} className="form-stack">
                  <div className="field">
                    <label htmlFor="report-title" className="field-label">
                      Report Title
                    </label>
                    <input
                      id="report-title"
                      type="text"
                      className="field-input"
                      value={reportTitle}
                      onChange={(e) => setReportTitle(e.target.value)}
                    />
                  </div>
                  <div className="btn-row">
                    <button type="submit" className="btn btn--primary" disabled={busy}>
                      Create Draft Report
                    </button>
                  </div>
                </form>

                <hr className="workflow-divider" />

                <h2 className="section-heading">Reports ({reports.length})</h2>
                {reports.length === 0 ? (
                  <p className="workflow-empty">No reports created for this assessment yet.</p>
                ) : (
                  <div className="form-stack">
                    <div className="field">
                      <label htmlFor="report-select" className="field-label">
                        Active Report
                      </label>
                      <select
                        id="report-select"
                        className="field-input"
                        value={selectedReportId}
                        onChange={(e) => setSelectedReportId(e.target.value)}
                      >
                        {reports.map((r) => (
                          <option key={r.id} value={r.id}>
                            {capDisplay(r.title, 64)} ({r.state})
                          </option>
                        ))}
                      </select>
                    </div>

                    {selectedReport && (
                      <div className="workflow-card workflow-card--selected">
                        <div className="workflow-card-head">
                          <strong>{capDisplay(selectedReport.title, 80)}</strong>
                          <span className="workflow-badge workflow-badge--gold">{selectedReport.state}</span>
                        </div>
                        <p className="field-help">
                          Format: {selectedReport.format} | Size: {selectedReport.sizeBytes} bytes
                          {selectedReport.sha256 ? ` | SHA-256: ${capDisplay(selectedReport.sha256, 24)}` : ""}
                        </p>
                        <div className="btn-row">
                          <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleGenerateReport()}>
                            Generate Markdown
                          </button>
                          <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleFinalizeReport()}>
                            Finalize Report
                          </button>
                          <button type="button" className="btn btn--secondary" disabled={busy} onClick={() => void handleExportReport(false)}>
                            Preview Markdown
                          </button>
                          <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void handleExportReport(true)}>
                            Download Markdown
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {exportedMarkdown !== null && (
                  <div className="workflow-card workflow-section-gap">
                    <h3 className="section-heading">Exported Markdown Preview (Escaped)</h3>
                    <pre className="workflow-markdown-pre">
                      <code>{exportedMarkdown}</code>
                    </pre>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </section>
    </main>
  );
}
