"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getSessionState, type SessionState } from "../../services/auth";
import {
  capDisplay,
  createDraftReport,
  exportReportMarkdown,
  finalizeReport,
  generateReport,
  listAssessmentEvidence,
  listAssessmentReports,
  runEvidenceIntegrityCheck,
  type EvidenceSummary,
  type ReportSummary,
} from "../../services/workflow";

export function WorkflowWorkspace() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [assessmentId, setAssessmentId] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [evidenceItems, setEvidenceItems] = useState<EvidenceSummary[]>([]);
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [reportTitle, setReportTitle] = useState("Assessment Security Report");
  const [selectedReportId, setSelectedReportId] = useState("");
  const [exportedMarkdown, setExportedMarkdown] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void getSessionState()
      .then((data) => {
        if (!active) return;
        setSession(data);
      })
      .catch(() => {
        if (!active) return;
        setError("Unable to load session state.");
      });
    if (typeof window !== "undefined") {
      const qs = new URLSearchParams(window.location.search);
      const fromUrl = qs.get("assessmentId");
      if (fromUrl) setAssessmentId(fromUrl);
    }
    return () => {
      active = false;
    };
  }, []);

  async function loadAssessment(e?: React.FormEvent, preserveNotice = false) {
    if (e) e.preventDefault();
    const id = assessmentId.trim();
    if (!id) {
      setError("Enter an assessment UUID to load evidence and reports.");
      return;
    }
    setLoading(true);
    setError(null);
    if (!preserveNotice) {
      setNotice(null);
      setExportedMarkdown(null);
    }

    const [evRes, repRes] = await Promise.all([listAssessmentEvidence(id), listAssessmentReports(id)]);
    setLoading(false);

    if (!evRes.ok) {
      setError(evRes.errorMessage ?? "Failed to load evidence.");
      return;
    }
    if (!repRes.ok) {
      setError(repRes.errorMessage ?? "Failed to load reports.");
      return;
    }
    setEvidenceItems(evRes.data ?? []);
    const repList = repRes.data ?? [];
    setReports(repList);
    setSelectedReportId((current) => repList.some((report) => report.id === current) ? current : (repList[0]?.id ?? ""));
    if (!preserveNotice) {
      setNotice(`Loaded ${evRes.data?.length ?? 0} evidence item(s) and ${repList.length} report(s).`);
    }
  }

  async function handleCheckIntegrity(evidenceId: string) {
    if (!session?.csrfToken) {
      setError("Authenticated session required for integrity checks.");
      return;
    }
    setError(null);
    setNotice(null);
    const res = await runEvidenceIntegrityCheck(evidenceId, session.csrfToken);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Integrity check failed.");
      return;
    }
    setNotice(`Integrity check recorded: ${capDisplay(res.data.result, 48)}.`);
    await loadAssessment(undefined, true);
  }

  async function handleCreateReport(e: React.FormEvent) {
    e.preventDefault();
    if (!session?.csrfToken) {
      setError("Authenticated session required to create a report.");
      return;
    }
    const id = assessmentId.trim();
    if (!id || !reportTitle.trim()) {
      setError("Assessment ID and report title are required.");
      return;
    }
    setError(null);
    setNotice(null);
    const idemKey = typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `rep-${Date.now()}`;
    const res = await createDraftReport(id, reportTitle.trim(), idemKey, session.csrfToken);
    if (!res.ok || !res.data) {
      setError(res.errorMessage ?? "Failed to create draft report.");
      return;
    }
    setSelectedReportId(res.data.id);
    setNotice(`Draft report created (${capDisplay(res.data.id, 40)}).`);
    await loadAssessment(undefined, true);
  }

  async function handleGenerateReport() {
    if (!session?.csrfToken || !selectedReportId) {
      setError("Select a draft report first.");
      return;
    }
    setError(null);
    setNotice(null);
    const res = await generateReport(selectedReportId, "Generate redacted Markdown report", session.csrfToken);
    if (!res.ok) {
      setError(res.errorMessage ?? "Report generation failed.");
      return;
    }
    setNotice("Markdown report generated with redacted evidence provenance.");
    await loadAssessment(undefined, true);
  }

  async function handleFinalizeReport() {
    if (!session?.csrfToken || !selectedReportId) {
      setError("Select a generated report first.");
      return;
    }
    setError(null);
    setNotice(null);
    const res = await finalizeReport(selectedReportId, "Human researcher finalized report", session.csrfToken);
    if (!res.ok) {
      setError(res.errorMessage ?? "Report finalization failed.");
      return;
    }
    setNotice("Report finalized.");
    await loadAssessment(undefined, true);
  }

  async function handleExportReport() {
    if (!selectedReportId) {
      setError("Select a report to export.");
      return;
    }
    setError(null);
    setNotice(null);
    const res = await exportReportMarkdown(selectedReportId);
    if (!res.ok || res.data === undefined) {
      setError(res.errorMessage ?? "Report export failed.");
      return;
    }
    setExportedMarkdown(res.data);
    setNotice("Report exported and audited.");
  }

  if (session && session.state !== "authenticated") {
    return (
      <main id="main-content" className="shell-main">
        <section className="panel" aria-labelledby="workflow-auth-title">
          <p className="panel-eyebrow">Assessment Workflow</p>
          <h1 id="workflow-auth-title" className="panel-title">
            Sign in required
          </h1>
          <p className="panel-subtitle">
            Authenticate with your researcher session before reviewing evidence or exporting reports.
          </p>
          <div className="form-actions">
            <Link href="/login" className="btn btn-primary">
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
          Evidence Review &amp; Report Export
        </h1>
        <p className="panel-subtitle">
          Check captured evidence and export redacted Markdown reports.
        </p>

        {error && (
          <div role="alert" className="banner banner-error">
            {capDisplay(error, 200)}
          </div>
        )}
        {notice && (
          <div role="status" className="banner banner-success">
            {capDisplay(notice, 200)}
          </div>
        )}

        <form onSubmit={loadAssessment} className="form-stack">
          <div className="field-group">
            <label htmlFor="workflow-assessment-id" className="field-label">
              Assessment ID
            </label>
            <input
              id="workflow-assessment-id"
              name="assessmentId"
              type="text"
              className="field-input field-mono"
              value={assessmentId}
              disabled={loading}
              onChange={(e) => {
                setAssessmentId(e.target.value);
                setEvidenceItems([]);
                setReports([]);
                setSelectedReportId("");
                setExportedMarkdown(null);
                setNotice(null);
                setError(null);
              }}
              placeholder="01950000-0000-7000-8000-000000000000"
              autoComplete="off"
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Loading assessment..." : "Load Assessment"}
            </button>
          </div>
        </form>
      </section>

      <section className="panel" aria-labelledby="workflow-evidence-title">
        <h2 id="workflow-evidence-title" className="section-heading">
          Evidence integrity
        </h2>
        <p className="panel-subtitle">
          Every evidence artifact is re-hashed before human verification. Corrupted or missing files cannot support a Verified finding.
        </p>
        {loading ? (
          <p className="panel-subtitle">Loading evidence items...</p>
        ) : evidenceItems.length === 0 ? (
          <p className="panel-subtitle">No evidence items loaded for this assessment yet.</p>
        ) : (
          <ul className="session-list">
            {evidenceItems.map((ev) => (
              <li key={ev.id} className="session-row">
                <div>
                  <div className="field-mono">{capDisplay(ev.id, 48)}</div>
                  <div className="panel-subtitle">
                    Kind: {capDisplay(ev.kind, 40)} | Integrity: {capDisplay(ev.integrityState, 32)} | Size: {ev.sizeBytes} bytes
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleCheckIntegrity(ev.id)}
                >
                  Verify Integrity
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel" aria-labelledby="workflow-report-title">
        <h2 id="workflow-report-title" className="section-heading">
          Reports
        </h2>
        <p className="panel-subtitle">
          New drafts include the assessment’s verified findings in the Confirmed section.
        </p>

        <form onSubmit={handleCreateReport} className="form-stack">
          <div className="field-group">
            <label htmlFor="workflow-report-title-input" className="field-label">
              New Report Title
            </label>
            <input
              id="workflow-report-title-input"
              type="text"
              className="field-input"
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary">
              Create Draft Report
            </button>
          </div>
        </form>

        {reports.length > 0 && (
          <div className="form-stack workflow-section-gap">
            <div className="field-group">
              <label htmlFor="workflow-report-select" className="field-label">
                Active Report
              </label>
              <select
                id="workflow-report-select"
                className="field-input"
                value={selectedReportId}
                onChange={(e) => {
                  setSelectedReportId(e.target.value);
                  setExportedMarkdown(null);
                }}
              >
                {reports.map((r) => (
                  <option key={r.id} value={r.id}>
                    {capDisplay(r.title, 64)} ({r.state})
                  </option>
                ))}
              </select>
            </div>

            <div className="form-actions">
              <button type="button" className="btn btn-secondary" onClick={() => void handleGenerateReport()}>
                Generate Markdown
              </button>
              <button type="button" className="btn btn-secondary" onClick={() => void handleFinalizeReport()}>
                Finalize Report
              </button>
              <button type="button" className="btn btn-primary" onClick={() => void handleExportReport()}>
                Export Markdown
              </button>
            </div>
          </div>
        )}

        {exportedMarkdown !== null && (
          <div className="recovery-box workflow-section-gap">
            <p className="field-label">Exported Markdown (Escaped Text Preview)</p>
            <pre className="field-mono workflow-markdown-pre">
              <code>{exportedMarkdown}</code>
            </pre>
          </div>
        )}
      </section>
    </main>
  );
}
