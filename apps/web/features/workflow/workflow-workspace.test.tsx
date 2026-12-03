import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WorkflowWorkspace } from "./workflow-workspace";

describe("M24 WorkflowWorkspace", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("loads evidence, runs integrity check, creates and exports a Markdown report safely", async () => {
    const assessmentId = "01950000-0000-7000-8000-000000000002";
    const evidenceId = "01950000-0000-7000-8000-000000000011";
    const reportId = "01950000-0000-7000-8000-000000000051";
    let reportCreated = false;

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();

      if (url.endsWith("/api/v1/session")) {
        return new Response(
          JSON.stringify({ state: "authenticated", csrfToken: "csrf-m24", user: { id: "u1", username: "researcher" } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/assessments/${assessmentId}/evidence`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: [{ id: evidenceId, kind: "http_exchange", integrityState: "ok", sha256: "abc", sizeBytes: 128, capturedAt: "2026-12-04T03:00:00Z" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/assessments/${assessmentId}/reports`) && method === "GET") {
        return new Response(
          JSON.stringify({
            items: reportCreated ? [{ id: reportId, assessmentId, title: "Demo Report", state: "draft", format: "markdown", sha256: null, sizeBytes: 0, createdAt: "2026-12-04T03:00:00Z", finalizedAt: null, findings: [] }] : [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/evidence/${evidenceId}/integrity-checks`) && method === "POST") {
        return new Response(JSON.stringify({ id: "chk-1", result: "match" }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes(`/assessments/${assessmentId}/reports`) && method === "POST") {
        const headers = new Headers(input instanceof Request ? input.headers : init?.headers);
        expect(headers.get("X-CSRF-Token")).toBe("csrf-m24");
        expect(headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9_-]{16,64}$/);
        reportCreated = true;
        return new Response(JSON.stringify({ id: reportId }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes(`/reports/${reportId}/generate`) && method === "POST") {
        return new Response(
          JSON.stringify({ id: reportId, assessmentId, title: "Demo Report", state: "draft", format: "markdown", sha256: "deadbeef", sizeBytes: 64, createdAt: "2026-12-04T03:00:00Z", finalizedAt: null, findings: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/reports/${reportId}/finalize`) && method === "POST") {
        return new Response(
          JSON.stringify({ id: reportId, assessmentId, title: "Demo Report", state: "final", format: "markdown", sha256: "deadbeef", sizeBytes: 64, createdAt: "2026-12-04T03:00:00Z", finalizedAt: "2026-12-04T03:05:00Z", findings: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(`/reports/${reportId}/content`) && method === "GET") {
        return new Response("# Demo Report\n\n## Confirmed\n\n- `Verified finding <script>alert(1)</script>`\n", {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "not_found", message: "Not found" } }), { status: 404 });
    });

    render(<WorkflowWorkspace />);
    await waitFor(() => expect(screen.getByLabelText("Assessment ID")).toBeTruthy());

    fireEvent.change(screen.getByLabelText("Assessment ID"), { target: { value: assessmentId } });
    fireEvent.click(screen.getByRole("button", { name: "Load Assessment" }));

    await waitFor(() => expect(screen.getByText(evidenceId)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Create Draft Report" }));
    await waitFor(() => expect(screen.getByText(/Draft report created/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Verify Integrity" }));
    await waitFor(() => expect(screen.getByText(/Integrity check recorded: match/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Generate Markdown" }));
    await waitFor(() => expect(screen.getByText(/Markdown report generated/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Finalize Report" }));
    await waitFor(() => expect(screen.getByText(/Report finalized/)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Export Markdown" }));
    await waitFor(() => expect(screen.getByText(/Verified finding <script>alert\(1\)<\/script>/)).toBeTruthy());
  });
});
