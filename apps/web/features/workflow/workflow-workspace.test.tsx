import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WorkflowWorkspace } from "./workflow-workspace";

describe("M24 WorkflowWorkspace guided flow", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("guides researcher from program creation through observations, evidence, findings, and Markdown export without UUID copying", async () => {
    const programId = "01950000-0000-7000-8000-000000000001";
    const targetId = "01950000-0000-7000-8000-000000000002";
    const assessmentId = "01950000-0000-7000-8000-000000000003";
    const evidenceId = "01950000-0000-7000-8000-000000000011";
    const findingId = "01950000-0000-7000-8000-000000000021";
    const reportId = "01950000-0000-7000-8000-000000000051";
    const providerId = "01950000-0000-7000-8000-000000000091";

    let hasProgram = false;
    let hasTarget = false;
    let hasScope = false;
    let hasAssessment = false;
    let hasFinding = false;
    let hasEvidence = false;
    let hasReport = false;

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();

      if (url.endsWith("/api/v1/session")) {
        return new Response(
          JSON.stringify({ state: "authenticated", csrfToken: "csrf-m24", user: { id: "u1", username: "researcher" } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/ai-providers") && method === "GET") {
        return new Response(
          JSON.stringify({
            items: [{ id: providerId, label: "Local Stub Provider", adapter: "local_stub", endpoint: "http://127.0.0.1:9999", model: "stub-1", locality: "local", disclosure: "Local fake provider for testing", enabled: true }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasProgram ? [{ id: programId, name: "Acme Scope", description: "Auth test", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/programs") && method === "POST") {
        hasProgram = true;
        return new Response(
          JSON.stringify({ id: programId, name: "Acme Scope", description: "Auth test", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasTarget ? [{ id: targetId, programId, kind: "domain", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "POST") {
        hasTarget = true;
        return new Response(
          JSON.stringify({ id: targetId, programId, kind: "domain", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasScope ? [{ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "POST") {
        hasScope = true;
        return new Response(
          JSON.stringify({ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasAssessment ? [{ id: assessmentId, programId, name: "Q4 Review", status: "draft", validationCurrent: false, targetCount: 1, evidenceCount: 1, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "POST") {
        hasAssessment = true;
        return new Response(
          JSON.stringify({ id: assessmentId, programId, name: "Q4 Review", status: "draft", validationCurrent: false, targetCount: 1, evidenceCount: 1, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/programs/${programId}/assets`) && method === "GET") {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (url.endsWith(`/assessments/${assessmentId}/observations/import`) && method === "POST") {
        expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("csrf-m24");
        expect(JSON.parse(String(init?.body))).toEqual({ rootDomain: "app.example.test", hosts: ["api.app.example.test"] });
        return Response.json({ observations: 1 }, { status: 201 });
      }
      if (url.endsWith(`/assessments/${assessmentId}/evidence`) && method === "POST") {
        expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("csrf-m24");
        expect(JSON.parse(String(init?.body))).toEqual({ content: "Inert evidence fixture" });
        hasEvidence = true;
        return Response.json({ id: evidenceId }, { status: 201 });
      }
      if (url.includes(`/assessments/${assessmentId}/evidence`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasEvidence ? [{ id: evidenceId, kind: "note", integrityState: "unchecked", sha256: "abc123", sizeBytes: 128, capturedAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/assessments/${assessmentId}/findings`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasFinding ? [{ id: findingId, programId, assessmentId, title: "IDOR Export", vulnerabilityClass: "bola", origin: "human", status: "draft", reportStatus: "unreported", description: "Observed unauthorized invoice", version: 1, createdAt: "2026-12-04T03:00:00Z" }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/assessments/${assessmentId}/findings`) && method === "POST") {
        hasFinding = true;
        return new Response(
          JSON.stringify({ id: findingId, programId, assessmentId, title: "IDOR Export", vulnerabilityClass: "bola", origin: "human", status: "draft", reportStatus: "unreported", description: "Observed unauthorized invoice", version: 1, createdAt: "2026-12-04T03:00:00Z" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/findings/${findingId}/validations`) && method === "GET") {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (url.includes(`/assessments/${assessmentId}/ai-outputs`) && method === "GET") {
        return Response.json({ items: [] });
      }
      if (url.includes(`/assessments/${assessmentId}/reports`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: hasReport ? [{ id: reportId, assessmentId, title: "Assessment Security Report", state: "draft", format: "markdown", sha256: "deadbeef", sizeBytes: 64, createdAt: "2026-12-04T03:00:00Z", finalizedAt: null, findings: [] }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/assessments/${assessmentId}/reports`) && method === "POST") {
        const headers = new Headers(input instanceof Request ? input.headers : init?.headers);
        expect(headers.get("X-CSRF-Token")).toBe("csrf-m24");
        hasReport = true;
        return new Response(JSON.stringify({ id: reportId }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      if (url.includes(`/reports/${reportId}/generate`) && method === "POST") {
        return new Response(
          JSON.stringify({ id: reportId, assessmentId, title: "Assessment Security Report", state: "draft", format: "markdown", sha256: "deadbeef", sizeBytes: 64, createdAt: "2026-12-04T03:00:00Z", finalizedAt: null, findings: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/reports/${reportId}/finalize`) && method === "POST") {
        return new Response(
          JSON.stringify({ id: reportId, assessmentId, title: "Assessment Security Report", state: "final", format: "markdown", sha256: "deadbeef", sizeBytes: 64, createdAt: "2026-12-04T03:00:00Z", finalizedAt: "2026-12-04T03:05:00Z", findings: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/reports/${reportId}/content`) && method === "GET") {
        return new Response("# Assessment Security Report\n\n- `<script>alert(1)</script>`\n", {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "not_found", message: "Not found" } }), { status: 404 });
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Program Name")).toBeTruthy());

    // Step 1: Create program, target, publish scope
    fireEvent.change(screen.getByLabelText("Program Name"), { target: { value: "Acme Scope" } });
    fireEvent.click(screen.getByRole("button", { name: "Create Program" }));
    await waitFor(() => expect(screen.getByText(/Program "Acme Scope" created/)).toBeTruthy());

    fireEvent.change(screen.getByLabelText("Target Value"), { target: { value: "app.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Register Target" }));
    await waitFor(() => expect(screen.getByText(/Target "app.example.test" registered/)).toBeTruthy());

    fireEvent.change(screen.getByLabelText("In-Scope Pattern"), { target: { value: "app.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Publish Scope Version" }));
    await waitFor(() => expect(screen.getByText(/Scope version v1 published/)).toBeTruthy());

    // Step 2: Create assessment
    fireEvent.click(screen.getByRole("button", { name: "2. Assessment" }));
    fireEvent.change(screen.getByLabelText("Assessment Name"), { target: { value: "Q4 Review" } });
    fireEvent.click(screen.getByRole("button", { name: "Create Draft Assessment" }));
    await waitFor(() => expect(screen.getByText(/Draft assessment "Q4 Review" created/)).toBeTruthy());

    // Step 3: Offline recon preview with per-line error reporting
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    fireEvent.change(screen.getByLabelText("Subdomain List (one host per line)"), {
      target: { value: "api.app.example.test\nAPI.APP.EXAMPLE.TEST\nhttp://bad-url\n" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
    await waitFor(() =>
      expect(screen.getByText(/Parsed 1 valid unique subdomain\(s\), 1 duplicate\(s\), and 1 line error\(s\)/)).toBeTruthy(),
    );

    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 1 observations.")).toBeTruthy());

    // Step 4: Evidence and findings
    fireEvent.click(screen.getByRole("button", { name: "4. Findings & Review" }));
    fireEvent.change(screen.getByLabelText("Evidence text"), { target: { value: "Inert evidence fixture" } });
    fireEvent.click(screen.getByRole("button", { name: "Save Evidence" }));
    await waitFor(() => expect(screen.getByText("Evidence saved.")).toBeTruthy());
    fireEvent.change(screen.getByLabelText("Finding Title"), { target: { value: "IDOR Export" } });
    fireEvent.change(screen.getByLabelText("Description"), { target: { value: "Observed unauthorized invoice" } });
    fireEvent.click(screen.getByRole("button", { name: "Create Candidate Finding" }));
    await waitFor(() => expect(screen.getByText(/Finding "IDOR Export" recorded/)).toBeTruthy());

    expect(screen.getByText(/Provider analysis is currently unavailable/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Request AI Recommendation" })).toBeNull();

    // Step 5: Report & Export
    fireEvent.click(screen.getByRole("button", { name: "5. Report & Export" }));
    fireEvent.click(screen.getByRole("button", { name: "Create Draft Report" }));
    await waitFor(() => expect(screen.getByText(/Draft report created/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Generate Markdown" }));
    await waitFor(() => expect(screen.getByText(/Markdown report generated/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Finalize Report" }));
    await waitFor(() => expect(screen.getByText(/Report finalized/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Preview Markdown" }));
    await waitFor(() => expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeTruthy());
  });

  it("loads a local subdomain file, previews duplicates and rejections, saves to the selected assessment, and shows the assets after a reload", async () => {
    const programId = "01950000-0000-7000-8000-0000000000a1";
    const assessmentId = "01950000-0000-7000-8000-0000000000a2";
    const assetId = "01950000-0000-7000-8000-0000000000a3";

    let saved = false;

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-recon", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [{ id: programId, name: "Recon Program", description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "GET") {
        return json({ items: [{ id: "t1", programId, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "GET") {
        return json({ items: [{ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return json({ items: [{ id: assessmentId, programId, name: "Recon Run", status: "draft", validationCurrent: true, targetCount: 1, evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assets`) && method === "GET") {
        return json({
          items: saved
            ? [{ id: assetId, programId, kind: "domain", canonicalValue: "api.app.example.test", scopeDecision: "unevaluated", origin: "import", lastSeenAt: "2026-12-04T03:00:00Z" }]
            : [],
        });
      }
      if (url.includes(`/assessments/${assessmentId}/observations/import`) && method === "POST") {
        expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("csrf-recon");
        expect(JSON.parse(String(init?.body))).toEqual({ rootDomain: "app.example.test", hosts: ["api.app.example.test", "portal.app.example.test"] });
        saved = true;
        return json({ observations: 2 }, 201);
      }
      if (url.includes("/ai-providers")) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/evidence`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/findings`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/reports`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/ai-outputs`)) return json({ items: [] });
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    // The recon step must let the researcher pick the assessment to save into.
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(assessmentId));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    const file = new File(
      [["api.app.example.test", "API.APP.EXAMPLE.TEST", "http://bad-url", "portal.app.example.test"].join("\n")],
      "inventory.txt",
      { type: "text/plain" },
    );
    fireEvent.change(screen.getByLabelText("Load Subdomain List From File"), { target: { files: [file] } });

    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(2\)/)).toBeTruthy());
    expect(screen.getByText("Duplicate Lines (1)")).toBeTruthy();
    expect(screen.getByText(/Line 3:.*Invalid hostname syntax/)).toBeTruthy();
    expect((screen.getByLabelText("Subdomain List (one host per line)") as HTMLTextAreaElement).value).toContain("portal.app.example.test");

    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 2 observations.")).toBeTruthy());
    await waitFor(() => expect(screen.getByText("api.app.example.test")).toBeTruthy());

    // Reload: a fresh mount re-reads the program inventory from the API.
    cleanup();
    render(<WorkflowWorkspace />);
    fireEvent.click(await screen.findByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect(screen.getByText("api.app.example.test")).toBeTruthy());
  });

  it("cancels a stale recon preview when the assessment, domain, or list changes", async () => {
    const programId = "01950000-0000-7000-8000-0000000000b1";
    const a1 = "01950000-0000-7000-8000-0000000000b2";
    const a2 = "01950000-0000-7000-8000-0000000000b3";
    const assessment = (id: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-stale", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [{ id: programId, name: "Stale Program", description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "GET") {
        return json({ items: [{ id: "t1", programId, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "GET") {
        return json({ items: [{ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return json({ items: [assessment(a1, "Run One"), assessment(a2, "Run Two")] });
      }
      if (url.includes(`/programs/${programId}/assets`) && method === "GET") {
        return json({ items: [] });
      }
      if (url.includes("/ai-providers")) return json({ items: [] });
      if (url.includes(`/assessments/${a1}/evidence`)) return json({ items: [] });
      if (url.includes(`/assessments/${a1}/findings`)) return json({ items: [] });
      if (url.includes(`/assessments/${a1}/reports`)) return json({ items: [] });
      if (url.includes(`/assessments/${a1}/ai-outputs`)) return json({ items: [] });
      if (url.includes(`/assessments/${a2}/evidence`)) return json({ items: [] });
      if (url.includes(`/assessments/${a2}/findings`)) return json({ items: [] });
      if (url.includes(`/assessments/${a2}/reports`)) return json({ items: [] });
      if (url.includes(`/assessments/${a2}/ai-outputs`)) return json({ items: [] });
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a1));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    fireEvent.change(screen.getByLabelText("Subdomain List (one host per line)"), {
      target: { value: "api.app.example.test" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());

    // Changing the target assessment invalidates the preview immediately.
    fireEvent.change(screen.getByLabelText("Recon Assessment"), { target: { value: a2 } });
    expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull();
    expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull();

    // A file read that resolves after a later input change must not republish.
    let resolveText!: (value: string) => void;
    const pending = new Promise<string>((resolve) => {
      resolveText = resolve;
    });
    const file = new File([""], "late.txt", { type: "text/plain" });
    Object.defineProperty(file, "text", { value: () => pending });
    fireEvent.change(screen.getByLabelText("Load Subdomain List From File"), { target: { files: [file] } });
    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "other.example.test" } });
    resolveText("api.app.example.test\n");
    await waitFor(() => expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull());
  });

  it("discovers a prepared inventory source into the preview and reports a missing source", async () => {
    const programId = "01950000-0000-7000-8000-0000000000c1";
    const a1 = "01950000-0000-7000-8000-0000000000c2";
    const a2 = "01950000-0000-7000-8000-0000000000c3";
    const assessment = (id: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-source", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [{ id: programId, name: "Source Program", description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "GET") {
        return json({ items: [{ id: "t1", programId, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "GET") {
        return json({ items: [{ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return json({ items: [assessment(a1, "Source Run"), assessment(a2, "No Source Run")] });
      }
      if (url.includes(`/programs/${programId}/assets`) && method === "GET") {
        return json({ items: [] });
      }
      if (url.endsWith(`/assessments/${a1}/inventory-source`) && method === "GET") {
        return json({ available: true, programId, content: "api.app.example.test\nportal.app.example.test\n" });
      }
      if (url.endsWith(`/assessments/${a1}/observations/import`) && method === "POST") {
        expect(JSON.parse(String(init?.body))).toEqual({
          rootDomain: "app.example.test",
          hosts: ["api.app.example.test", "portal.app.example.test"],
        });
        return json({ observations: 2 }, 201);
      }
      if (url.endsWith(`/assessments/${a2}/inventory-source`) && method === "GET") {
        return json({ available: false, programId, reason: "not_prepared" });
      }
      if (url.includes("/ai-providers")) return json({ items: [] });
      for (const id of [a1, a2]) {
        if (url.includes(`/assessments/${id}/evidence`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/findings`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/reports`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/ai-outputs`)) return json({ items: [] });
      }
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a1));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Discover from Source" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(2\)/)).toBeTruthy());
    expect((screen.getByLabelText("Subdomain List (one host per line)") as HTMLTextAreaElement).value).toContain(
      "api.app.example.test",
    );
    expect(screen.getByText(/Discovered 2 valid unique subdomain/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Save Observations" })).toBeTruthy();

    // The normal path saves the preview into the selected assessment.
    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 2 observations.")).toBeTruthy());

    // A different assessment without a prepared source shows a clear message and
    // leaves nothing stale to save.
    fireEvent.change(screen.getByLabelText("Recon Assessment"), { target: { value: a2 } });
    expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Discover from Source" }));
    await waitFor(() =>
      expect(screen.getByText(/No offline inventory source is prepared for this program/)).toBeTruthy(),
    );
    expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull();
  });

  it("cancels a recon preview when a global Active Program or Active Assessment changes", async () => {
    const p1 = "01950000-0000-7000-8000-0000000000e1";
    const p2 = "01950000-0000-7000-8000-0000000000e2";
    const a1 = "01950000-0000-7000-8000-0000000000e3";
    const a2 = "01950000-0000-7000-8000-0000000000e4";
    const b1 = "01950000-0000-7000-8000-0000000000e5";
    const program = (id: string, name: string) => ({
      id, name, description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z",
    });
    const assessment = (id: string, programId: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-global", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [program(p1, "First Program"), program(p2, "Second Program")] });
      }
      for (const [pid, items] of [
        [p1, [assessment(a1, p1, "Run One"), assessment(a2, p1, "Run Two")]],
        [p2, [assessment(b1, p2, "Other Run")]],
      ] as const) {
        if (url.includes(`/programs/${pid}/targets`) && method === "GET") {
          return json({ items: [{ id: `t-${pid}`, programId: pid, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
        }
        if (url.includes(`/programs/${pid}/scope-versions`) && method === "GET") {
          return json({ items: [{ id: `sv-${pid}`, programId: pid, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] });
        }
        if (url.includes(`/programs/${pid}/assessments`) && method === "GET") return json({ items });
        if (url.includes(`/programs/${pid}/assets`) && method === "GET") return json({ items: [] });
      }
      if (url.includes("/ai-providers")) return json({ items: [] });
      for (const id of [a1, a2, b1]) {
        if (url.includes(`/assessments/${id}/evidence`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/findings`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/reports`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/ai-outputs`)) return json({ items: [] });
      }
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a1));

    const previewOnce = async () => {
      fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
      fireEvent.change(screen.getByLabelText("Subdomain List (one host per line)"), {
        target: { value: "api.app.example.test" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
      await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());
    };

    await previewOnce();
    fireEvent.change(screen.getByLabelText("Active Assessment"), { target: { value: a2 } });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull());
    expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull();

    fireEvent.change(screen.getByLabelText("Recon Assessment"), { target: { value: a1 } });
    await previewOnce();
    fireEvent.change(screen.getByLabelText("Active Program"), { target: { value: p2 } });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull());
    expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull();
  });

  it("ignores a Discover response that resolves after the active assessment changes, then saves the matching preview", async () => {
    const programId = "01950000-0000-7000-8000-0000000000f1";
    const a1 = "01950000-0000-7000-8000-0000000000f2";
    const a2 = "01950000-0000-7000-8000-0000000000f3";
    const assessment = (id: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });
    let resolveLate!: (response: Response) => void;
    const late = new Promise<Response>((resolve) => {
      resolveLate = resolve;
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-late", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [{ id: programId, name: "Late Program", description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/targets`) && method === "GET") {
        return json({ items: [{ id: "t1", programId, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/scope-versions`) && method === "GET") {
        return json({ items: [{ id: "sv-1", programId, versionNo: 1, rulesVersionId: "rv-1", reason: "v1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return json({ items: [assessment(a1, "Run One"), assessment(a2, "Run Two")] });
      }
      if (url.includes(`/programs/${programId}/assets`) && method === "GET") {
        return json({ items: [] });
      }
      if (url.endsWith(`/assessments/${a1}/inventory-source`) && method === "GET") return late;
      if (url.endsWith(`/assessments/${a2}/inventory-source`) && method === "GET") {
        return json({ available: true, programId, content: "one.app.example.test\ntwo.app.example.test\n" });
      }
      if (url.endsWith(`/assessments/${a2}/observations/import`) && method === "POST") {
        expect(JSON.parse(String(init?.body))).toEqual({
          rootDomain: "app.example.test",
          hosts: ["one.app.example.test", "two.app.example.test"],
        });
        return json({ observations: 2 }, 201);
      }
      if (url.includes("/ai-providers")) return json({ items: [] });
      for (const id of [a1, a2]) {
        if (url.includes(`/assessments/${id}/evidence`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/findings`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/reports`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/ai-outputs`)) return json({ items: [] });
      }
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a1));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Discover from Source" }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/assessments/${a1}/inventory-source`))).toBe(true),
    );

    fireEvent.change(screen.getByLabelText("Active Assessment"), { target: { value: a2 } });
    resolveLate(Response.json({ available: true, programId, content: "stale.app.example.test\n" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a2));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull());
    expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull();
    expect(screen.queryByText(/Discovered 1 valid unique subdomain/)).toBeNull();

    // The next Discover uses the new context and saves into that assessment.
    await waitFor(() => expect((screen.getByRole("button", { name: "Discover from Source" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "Discover from Source" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(2\)/)).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 2 observations.")).toBeTruthy());
  });

  it("clears the old assessment and blocks Discover/Save until the new program's assessment list arrives", async () => {
    const p1 = "01950000-0000-7000-8000-0000000000d1";
    const p2 = "01950000-0000-7000-8000-0000000000d2";
    const a1 = "01950000-0000-7000-8000-0000000000d3";
    const b1 = "01950000-0000-7000-8000-0000000000d4";
    const program = (id: string, name: string) => ({
      id, name, description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z",
    });
    const assessment = (id: string, programId: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });
    let resolveP2!: (response: Response) => void;
    const p2Assessments = new Promise<Response>((resolve) => {
      resolveP2 = resolve;
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-switch", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [program(p1, "First Program"), program(p2, "Second Program")] });
      }
      if (url.includes(`/programs/${p1}/targets`) && method === "GET") {
        return json({ items: [{ id: "t1", programId: p1, kind: "hostname", canonicalValue: "app.example.test", displayValue: "app.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${p2}/targets`) && method === "GET") {
        return json({ items: [{ id: "t2", programId: p2, kind: "hostname", canonicalValue: "new.example.test", displayValue: "new.example.test", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes("/scope-versions") && method === "GET") return json({ items: [] });
      if (url.includes(`/programs/${p1}/assessments`) && method === "GET") {
        return json({ items: [assessment(a1, p1, "Run One")] });
      }
      if (url.includes(`/programs/${p2}/assessments`) && method === "GET") {
        return p2Assessments;
      }
      if (url.includes("/assets") && method === "GET") return json({ items: [] });
      if (url.includes("/ai-providers")) return json({ items: [] });
      if (url.endsWith(`/assessments/${a1}/inventory-source`) && method === "GET") {
        return json({ available: true, programId: p1, content: "old.app.example.test\n" });
      }
      if (url.endsWith(`/assessments/${b1}/inventory-source`) && method === "GET") {
        return json({ available: true, programId: p2, content: "new.app.example.test\n" });
      }
      if (url.endsWith(`/assessments/${b1}/observations/import`) && method === "POST") {
        expect(JSON.parse(String(init?.body))).toEqual({
          rootDomain: "app.example.test",
          hosts: ["new.app.example.test"],
        });
        return json({ observations: 1 }, 201);
      }
      for (const id of [a1, b1]) {
        if (url.includes(`/assessments/${id}/evidence`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/findings`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/reports`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/ai-outputs`)) return json({ items: [] });
      }
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    await waitFor(() => expect((screen.getByLabelText("Active Program") as HTMLSelectElement).value).toBe(p1));
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(a1));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    fireEvent.change(screen.getByLabelText("Subdomain List (one host per line)"), {
      target: { value: "api.app.example.test" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());
    expect(screen.getByRole("button", { name: "Save Observations" })).toBeTruthy();

    // Switching the Active Program clears the old assessment and cancels the
    // preview before the new program's assessment list resolves.
    fireEvent.change(screen.getByLabelText("Active Program"), { target: { value: p2 } });
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(""));
    expect(screen.queryByRole("button", { name: "Save Observations" })).toBeNull();
    const discoverWhileLoading = screen.getByRole("button", { name: "Discover from Source" }) as HTMLButtonElement;
    expect(discoverWhileLoading.disabled).toBe(true);

    const callsBeforeClick = fetchMock.mock.calls.length;
    fireEvent.click(discoverWhileLoading);
    expect(fetchMock.mock.calls.length).toBe(callsBeforeClick);
    expect(
      fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/assessments/${a1}/inventory-source`)),
    ).toBe(false);
    expect(
      fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/assessments/${a1}/observations/import`)),
    ).toBe(false);

    // A late Discover response from the previous program would land here; the
    // new assessment only becomes usable once its own list resolves.
    resolveP2(
      new Response(JSON.stringify({ items: [assessment(b1, p2, "Run Two")] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(b1));
    await waitFor(() => expect((screen.getByRole("button", { name: "Discover from Source" }) as HTMLButtonElement).disabled).toBe(false));

    fireEvent.click(screen.getByRole("button", { name: "Discover from Source" }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/assessments/${b1}/inventory-source`))).toBe(true),
    );
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 1 observations.")).toBeTruthy());
    expect(
      fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/assessments/${a1}/inventory-source`)),
    ).toBe(false);
  });

  it("ignores a late assessment list response from the program that was left", async () => {
    const p1 = "01950000-0000-7000-8000-0000000000e6";
    const p2 = "01950000-0000-7000-8000-0000000000e7";
    const a1 = "01950000-0000-7000-8000-0000000000e8";
    const b1 = "01950000-0000-7000-8000-0000000000e9";
    const program = (id: string, name: string) => ({
      id, name, description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z",
    });
    const assessment = (id: string, programId: string, name: string) => ({
      id, programId, name, status: "draft", validationCurrent: true, targetCount: 1,
      evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z",
    });
    let resolveP2!: (response: Response) => void;
    const p2Assessments = new Promise<Response>((resolve) => {
      resolveP2 = resolve;
    });

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-late-list", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [program(p1, "First Program"), program(p2, "Second Program")] });
      }
      if (url.includes(`/programs/${p1}/assessments`) && method === "GET") {
        return json({ items: [assessment(a1, p1, "Run One")] });
      }
      if (url.includes(`/programs/${p2}/assessments`) && method === "GET") {
        return p2Assessments;
      }
      if (url.includes("/targets") && method === "GET") return json({ items: [] });
      if (url.includes("/scope-versions") && method === "GET") return json({ items: [] });
      if (url.includes("/assets") && method === "GET") return json({ items: [] });
      if (url.includes("/ai-providers")) return json({ items: [] });
      for (const id of [a1, b1]) {
        if (url.includes(`/assessments/${id}/evidence`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/findings`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/reports`)) return json({ items: [] });
        if (url.includes(`/assessments/${id}/ai-outputs`)) return json({ items: [] });
      }
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    await waitFor(() => expect((screen.getByLabelText("Active Assessment") as HTMLSelectElement).value).toBe(a1));

    // Leave p1 while its replacement (p2) is still loading, then return to p1.
    fireEvent.change(screen.getByLabelText("Active Program"), { target: { value: p2 } });
    await waitFor(() => expect((screen.getByLabelText("Active Assessment") as HTMLSelectElement).value).toBe(""));
    fireEvent.change(screen.getByLabelText("Active Program"), { target: { value: p1 } });
    await waitFor(() => expect((screen.getByLabelText("Active Assessment") as HTMLSelectElement).value).toBe(a1));

    // The late p2 list must not repopulate the assessment selector.
    resolveP2(
      new Response(JSON.stringify({ items: [assessment(b1, p2, "Run Two")] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await waitFor(() => expect((screen.getByLabelText("Active Program") as HTMLSelectElement).value).toBe(p1));
    expect((screen.getByLabelText("Active Assessment") as HTMLSelectElement).value).toBe(a1);
    expect(screen.queryByText(/Run Two/)).toBeNull();
  });

  it("saves the canonical root domain after a preview typed with surrounding whitespace and a trailing dot", async () => {
    const programId = "01950000-0000-7000-8000-0000000000ea";
    const assessmentId = "01950000-0000-7000-8000-0000000000eb";
    const importBodies: Array<{ rootDomain: string; hosts: string[] }> = [];

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

      if (url.endsWith("/api/v1/session")) {
        return json({ state: "authenticated", csrfToken: "csrf-domain", user: { id: "u1", username: "researcher" } });
      }
      if (url.endsWith("/api/v1/programs") && method === "GET") {
        return json({ items: [{ id: programId, name: "Domain Program", description: "d", status: "active", rulesVersionId: "rv-1", createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes(`/programs/${programId}/assessments`) && method === "GET") {
        return json({ items: [{ id: assessmentId, programId, name: "Domain Run", status: "draft", validationCurrent: true, targetCount: 1, evidenceCount: 0, findingCount: 0, reportCount: 0, version: 1, createdAt: "2026-12-04T03:00:00Z" }] });
      }
      if (url.includes("/targets") && method === "GET") return json({ items: [] });
      if (url.includes("/scope-versions") && method === "GET") return json({ items: [] });
      if (url.includes("/assets") && method === "GET") return json({ items: [] });
      if (url.includes("/ai-providers")) return json({ items: [] });
      if (url.endsWith(`/assessments/${assessmentId}/observations/import`) && method === "POST") {
        importBodies.push(JSON.parse(String(init?.body)));
        return json({ observations: 1 }, 201);
      }
      if (url.includes(`/assessments/${assessmentId}/evidence`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/findings`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/reports`)) return json({ items: [] });
      if (url.includes(`/assessments/${assessmentId}/ai-outputs`)) return json({ items: [] });
      return json({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Active Program")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "3. Recon & Assets" }));
    await waitFor(() => expect((screen.getByLabelText("Recon Assessment") as HTMLSelectElement).value).toBe(assessmentId));

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: " APP.EXAMPLE.TEST. " } });
    fireEvent.change(screen.getByLabelText("Subdomain List (one host per line)"), {
      target: { value: "api.app.example.test" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());

    // Rewriting the same domain without the whitespace and trailing dot does not
    // invalidate the preview; a genuinely different domain does.
    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "app.example.test" } });
    expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: "other.example.test" } });
    await waitFor(() => expect(screen.queryByText(/Valid Deduplicated Observations/)).toBeNull());

    fireEvent.change(screen.getByLabelText("Root Domain"), { target: { value: " APP.EXAMPLE.TEST. " } });
    fireEvent.click(screen.getByRole("button", { name: "Preview Recon Lines" }));
    await waitFor(() => expect(screen.getByText(/Valid Deduplicated Observations \(1\)/)).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Save Observations" }));
    await waitFor(() => expect(screen.getByText("Saved 1 observations.")).toBeTruthy());
    expect(importBodies).toEqual([{ rootDomain: "app.example.test", hosts: ["api.app.example.test"] }]);
  });
});
