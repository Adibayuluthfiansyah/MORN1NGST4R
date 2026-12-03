import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import {
  AccountRecoveryPanel,
  BootstrapForm,
  HomeWorkspace,
  LoginForm,
  RecoveryForm,
} from "./auth-shell";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("M13 auth screens", () => {
  it("renders setup_required overview with bootstrap CTA", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      jsonResponse({ state: "setup_required", csrfToken: "csrf-anon-1" }),
    );
    render(<HomeWorkspace />);
    expect(await screen.findByText(/First-run initialization is required/i)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Initialize Account/i }).getAttribute("href")).toBe("/bootstrap");
  });

  it("validates login fields and signs in via generated client with CSRF header", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(jsonResponse({ state: "anonymous", csrfToken: "csrf-login-1" }))
      .mockResolvedValueOnce(
        jsonResponse({
          state: "authenticated",
          csrfToken: "csrf-sess-1",
          sessionId: "sess-1",
          user: { id: "u1", username: "researcher" },
        }),
      );

    render(<LoginForm />);
    fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));
    expect(await screen.findByText(/Enter both username and password/i)).toBeTruthy();

    fireEvent.change(screen.getByLabelText(/^Username$/i), { target: { value: "researcher" } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: "correct horse battery staple" } });
    fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));

    expect(await screen.findByText(/Signed in as researcher/i)).toBeTruthy();
    const postCall = fetchMock.mock.calls[1];
    expect(String(postCall?.[0])).toBe("/api/v1/session/login");
    const headers = new Headers((postCall?.[1] as RequestInit | undefined)?.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-login-1");
  });

  it("submits bootstrap setup and displays one-time recovery code once", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(jsonResponse({ state: "setup_required", csrfToken: "csrf-boot-1" }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            user: { id: "u1", username: "researcher" },
            recoveryCode: "TEST-ONLY-CODE-1234",
            csrfToken: "csrf-sess-2",
          },
          201,
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          state: "authenticated",
          csrfToken: "csrf-sess-2",
          sessionId: "sess-2",
          user: { id: "u1", username: "researcher" },
        }),
      );

    render(<BootstrapForm />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    fireEvent.change(screen.getByLabelText(/Bootstrap Secret/i), { target: { value: "boot-secret" } });
    fireEvent.change(screen.getByLabelText(/^Username$/i), { target: { value: "researcher" } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: "correct horse battery staple" } });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), {
      target: { value: "correct horse battery staple" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Initialize Account/i }));

    expect(await screen.findByTestId("recovery-code-value")).toBeTruthy();
    expect(screen.getByTestId("recovery-code-value").textContent).toBe("TEST-ONLY-CODE-1234");
  });

  it("switches /recovery to reconcile mode when recovery_required is active", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({
          state: "recovery_required",
          csrfToken: "csrf-rec-1",
          recovery: { reason: "database_older", detectedAt: "2026-12-03T00:00:00Z" },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          generation: 2,
          revokedSessions: 1,
          cancelledJobs: 0,
          recoveryCode: "RECONCILED-CODE-9999",
        }),
      )
      .mockResolvedValueOnce(jsonResponse({ state: "anonymous", csrfToken: "csrf-anon-2" }));

    render(<RecoveryForm />);
    expect(await screen.findByRole("heading", { name: /Reconcile Restored Database/i })).toBeTruthy();

    fireEvent.change(screen.getByLabelText(/Restored Account Password/i), { target: { value: "old pass 12345" } });
    fireEvent.change(screen.getByLabelText(/^New Password$/i), { target: { value: "new strong pass 12345" } });
    fireEvent.change(screen.getByLabelText(/Confirm New Password/i), { target: { value: "new strong pass 12345" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /Reconcile Installation/i }));

    expect(await screen.findByText(/Recovery generation 2 active/i)).toBeTruthy();
    expect(screen.getByTestId("recovery-code-value").textContent).toBe("RECONCILED-CODE-9999");
  });

  it("issues a new recovery code to a signed-in user via recovery_code_rotate grant (TD-M4-01)", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({
          state: "authenticated",
          csrfToken: "csrf-acc-1",
          sessionId: "sess-9",
          user: { id: "u1", username: "researcher" },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ grantId: "0194b1a0-0000-7000-8000-000000000099", purpose: "recovery_code_rotate" }),
      )
      .mockResolvedValueOnce(jsonResponse({ recoveryCode: "ROTATED-CODE-7777" }));

    render(<AccountRecoveryPanel />);
    expect(await screen.findByRole("heading", { name: /Issue New Recovery Code/i })).toBeTruthy();

    fireEvent.change(screen.getByLabelText(/Current Password/i), { target: { value: "correct horse battery staple" } });
    fireEvent.click(screen.getByRole("button", { name: /Issue New Recovery Code/i }));

    await waitFor(() => {
      expect(screen.getByTestId("recovery-code-value").textContent).toBe("ROTATED-CODE-7777");
    });
    expect(String(fetchMock.mock.calls[1]?.[0])).toBe("/api/v1/session/reauthenticate");
    expect(String(fetchMock.mock.calls[2]?.[0])).toBe("/api/v1/account/recovery-code");
  });
});
