"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import {
  getSessionState,
  loginSession,
  logoutSession,
  reauthenticate,
  reconcileRecovery,
  resetPasswordWithRecoveryCode,
  rotateRecoveryCode,
  setupAccount,
  type ApiFailure,
  type SessionState,
} from "../../services/auth";

function toErrorMessage(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err && typeof (err as ApiFailure).message === "string") {
    return (err as ApiFailure).message;
  }
  return "Request failed. Check that the local backend is reachable.";
}

function RecoveryCodeBox({ code, heading }: { code: string; heading: string }) {
  return (
    <section aria-label={heading} className="code-reveal">
      <div role="status" className="alert alert--warning">
        <span aria-hidden="true">▲</span>
        <span>Save this one-time recovery code now. It is shown once and cannot be retrieved later.</span>
      </div>
      <code className="code-reveal-value" data-testid="recovery-code-value">
        {code}
      </code>
    </section>
  );
}

export function HomeWorkspace() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getSessionState()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (active) setError(toErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleLogout() {
    if (!session) return;
    setBusy(true);
    setError(null);
    try {
      await logoutSession(session.csrfToken);
      const next = await getSessionState();
      setSession(next);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="main-content" className="shell-main">
      <section className="panel">
        <p className="panel-eyebrow">Local Security Assessment Workstation</p>
        <h1 className="panel-title">MORN1NGST4R</h1>
        <p className="panel-subtitle">
          Evidence-driven security assessment, with human-verified findings.
        </p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span aria-hidden="true">✕</span>
            <span>{error}</span>
          </div>
        )}

        {!session && !error && (
          <p role="status" className="field-help">
            Loading session state…
          </p>
        )}

        {session?.state === "setup_required" && (
          <>
            <div role="status" className="alert alert--warning">
              <span aria-hidden="true">▲</span>
              <span>First-run initialization is required before signing in.</span>
            </div>
            <div className="btn-row">
              <Link href="/bootstrap" className="btn btn--primary">
                Initialize Account
              </Link>
            </div>
          </>
        )}

        {session?.state === "recovery_required" && (
          <>
            <div role="alert" className="alert alert--warning">
              <span aria-hidden="true">▲</span>
              <span>
                Database restore detected ({session.recovery?.reason ?? "recovery_required"}). Reconcile the
                installation before signing in.
              </span>
            </div>
            <div className="btn-row">
              <Link href="/recovery" className="btn btn--primary">
                Open Recovery Reconciliation
              </Link>
            </div>
          </>
        )}

        {session?.state === "anonymous" && (
          <div className="btn-row">
            <Link href="/login" className="btn btn--primary">
              Sign In
            </Link>
            <Link href="/recovery" className="btn btn--secondary">
              Use Recovery Code
            </Link>
          </div>
        )}

        {session?.state === "authenticated" && (
          <>
            <div role="status" className="alert alert--success">
              <span aria-hidden="true">✓</span>
              <span>Signed in as {session.user?.username ?? "researcher"}.</span>
            </div>
            <dl className="meta-list">
              <dt>Researcher</dt>
              <dd>{session.user?.username}</dd>
              <dt>Session ID</dt>
              <dd>{session.sessionId ?? "—"}</dd>
            </dl>
            <div className="btn-row">
              <Link href="/account" className="btn btn--primary">
                Account &amp; Recovery Code
              </Link>
              <button type="button" className="btn btn--secondary" disabled={busy} onClick={handleLogout}>
                {busy ? "Signing out…" : "Sign Out"}
              </button>
            </div>
          </>
        )}
      </section>
    </main>
  );
}

export function LoginForm() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getSessionState()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (active) setError(toErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setFieldError(null);
    setError(null);
    if (username.trim() === "" || password === "") {
      setFieldError("Enter both username and password.");
      return;
    }
    setBusy(true);
    try {
      const current = session ?? (await getSessionState());
      const loggedIn = await loginSession(current.csrfToken, { username: username.trim(), password });
      setPassword("");
      setSession(loggedIn);
    } catch (err) {
      setError(toErrorMessage(err));
      if (typeof err === "object" && err !== null && (err as ApiFailure).code === "csrf_invalid") {
        getSessionState().then(setSession).catch(() => {});
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="main-content" className="shell-main shell-main--narrow">
      <section className="panel">
        <p className="panel-eyebrow">Researcher Access</p>
        <h1 className="panel-title">Sign In</h1>
        <p className="panel-subtitle">Authenticate to your local MORN1NGST4R session.</p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span aria-hidden="true">✕</span>
            <span>{error}</span>
          </div>
        )}

        {session?.state === "setup_required" && (
          <div role="status" className="alert alert--warning">
            <span aria-hidden="true">▲</span>
            <span>
              No account exists yet. <Link href="/bootstrap">Initialize your account</Link> first.
            </span>
          </div>
        )}

        {session?.state === "recovery_required" && (
          <div role="alert" className="alert alert--warning">
            <span aria-hidden="true">▲</span>
            <span>
              Recovery reconciliation is required. <Link href="/recovery">Open recovery</Link>.
            </span>
          </div>
        )}

        {session?.state === "authenticated" ? (
          <>
            <div role="status" className="alert alert--success">
              <span aria-hidden="true">✓</span>
              <span>Signed in as {session.user?.username ?? "researcher"}.</span>
            </div>
            <div className="btn-row">
              <Link href="/account" className="btn btn--primary">
                Open Account
              </Link>
              <Link href="/" className="btn btn--secondary">
                Overview
              </Link>
            </div>
          </>
        ) : (
          <form onSubmit={handleSubmit} className="form-stack" noValidate>
            <div className="field">
              <label htmlFor="login-username" className="field-label">
                Username
              </label>
              <input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                className="field-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                aria-invalid={fieldError ? "true" : undefined}
                aria-describedby={fieldError ? "login-field-error" : undefined}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="login-password" className="field-label">
                Password
              </label>
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                className="field-input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={fieldError ? "true" : undefined}
                aria-describedby={fieldError ? "login-field-error" : undefined}
                required
              />
            </div>

            {fieldError && (
              <p id="login-field-error" role="alert" className="field-error">
                ✕ {fieldError}
              </p>
            )}

            <div className="btn-row">
              <button type="submit" className="btn btn--primary" disabled={busy}>
                {busy ? "Signing in…" : "Sign In"}
              </button>
            </div>
          </form>
        )}

        <footer className="panel-footer">
          <Link href="/recovery">Lost password? Use recovery code</Link>
          <Link href="/bootstrap">First-run setup</Link>
        </footer>
      </section>
    </main>
  );
}

export function BootstrapForm() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [bootstrapSecret, setBootstrapSecret] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [createdCode, setCreatedCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getSessionState()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (active) setError(toErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setFieldError(null);
    setError(null);
    if (bootstrapSecret.trim() === "" || username.trim() === "" || password === "") {
      setFieldError("All fields are required.");
      return;
    }
    if (password !== confirmPassword) {
      setFieldError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const current = session ?? (await getSessionState());
      const res = await setupAccount(current.csrfToken, {
        bootstrapSecret: bootstrapSecret.trim(),
        username: username.trim(),
        password,
      });
      setBootstrapSecret("");
      setPassword("");
      setConfirmPassword("");
      setCreatedCode(res.recoveryCode);
      const refreshed = await getSessionState();
      setSession(refreshed);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="main-content" className="shell-main shell-main--narrow">
      <section className="panel">
        <p className="panel-eyebrow">First-Run Initialization</p>
        <h1 className="panel-title">Initialize Local Account</h1>
        <p className="panel-subtitle">
          Enter the one-time bootstrap secret from the local runtime file to create the researcher account.
        </p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span aria-hidden="true">✕</span>
            <span>{error}</span>
          </div>
        )}

        {createdCode ? (
          <>
            <div role="status" className="alert alert--success">
              <span aria-hidden="true">✓</span>
              <span>Account initialized and session started.</span>
            </div>
            <RecoveryCodeBox code={createdCode} heading="Initial recovery code" />
            <div className="btn-row">
              <Link href="/account" className="btn btn--primary">
                Continue to Account
              </Link>
            </div>
          </>
        ) : (
          <form onSubmit={handleSubmit} className="form-stack" noValidate>
            <div className="field">
              <label htmlFor="bootstrap-secret" className="field-label">
                Bootstrap Secret
              </label>
              <input
                id="bootstrap-secret"
                name="bootstrapSecret"
                type="password"
                autoComplete="off"
                className="field-input field-input--mono"
                value={bootstrapSecret}
                onChange={(e) => setBootstrapSecret(e.target.value)}
                required
              />
              <p className="field-help">Read once from the memory-backed bootstrap file; never logged.</p>
            </div>

            <div className="field">
              <label htmlFor="bootstrap-username" className="field-label">
                Username
              </label>
              <input
                id="bootstrap-username"
                name="username"
                type="text"
                autoComplete="username"
                className="field-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="bootstrap-password" className="field-label">
                Password
              </label>
              <input
                id="bootstrap-password"
                name="password"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <p className="field-help">Use a strong passphrase of at least 12 characters.</p>
            </div>

            <div className="field">
              <label htmlFor="bootstrap-confirm" className="field-label">
                Confirm Password
              </label>
              <input
                id="bootstrap-confirm"
                name="confirmPassword"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                aria-invalid={fieldError ? "true" : undefined}
                required
              />
            </div>

            {fieldError && (
              <p role="alert" className="field-error">
                ✕ {fieldError}
              </p>
            )}

            <div className="btn-row">
              <button type="submit" className="btn btn--primary" disabled={busy}>
                {busy ? "Initializing…" : "Initialize Account"}
              </button>
            </div>
          </form>
        )}

        <footer className="panel-footer">
          <Link href="/login">Already initialized? Sign in</Link>
        </footer>
      </section>
    </main>
  );
}

export function RecoveryForm() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [recoveryCode, setRecoveryCode] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [confirmRevocation, setConfirmRevocation] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [newCode, setNewCode] = useState<string | null>(null);
  const [reconcileSummary, setReconcileSummary] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getSessionState()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (active) setError(toErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const isReconcile = session?.state === "recovery_required";

  async function handleReset(e: FormEvent) {
    e.preventDefault();
    setFieldError(null);
    setError(null);
    if (recoveryCode.trim() === "" || newPassword === "") {
      setFieldError("Enter your recovery code and a new password.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setFieldError("New passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const current = session ?? (await getSessionState());
      const res = await resetPasswordWithRecoveryCode(current.csrfToken, {
        recoveryCode: recoveryCode.trim(),
        newPassword,
      });
      setRecoveryCode("");
      setNewPassword("");
      setConfirmPassword("");
      setNewCode(res.recoveryCode);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleReconcile(e: FormEvent) {
    e.preventDefault();
    setFieldError(null);
    setError(null);
    if (currentPassword === "" || newPassword === "") {
      setFieldError("Enter your current password and a new password.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setFieldError("New passwords do not match.");
      return;
    }
    if (!confirmRevocation) {
      setFieldError("Confirm revocation of all restored sessions, approvals, labs, and jobs.");
      return;
    }
    setBusy(true);
    try {
      const current = session ?? (await getSessionState());
      const res = await reconcileRecovery(current.csrfToken, {
        password: currentPassword,
        newPassword,
        confirmRevocation: true,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setNewCode(res.recoveryCode);
      setReconcileSummary(
        `Recovery generation ${res.generation} active (${res.revokedSessions} sessions revoked, ${res.cancelledJobs} jobs cancelled).`,
      );
      const next = await getSessionState();
      setSession(next);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="main-content" className="shell-main shell-main--narrow">
      <section className="panel">
        <p className="panel-eyebrow">{isReconcile ? "Restore Reconciliation" : "Account Recovery"}</p>
        <h1 className="panel-title">
          {isReconcile ? "Reconcile Restored Database" : "Reset Password with Recovery Code"}
        </h1>
        <p className="panel-subtitle">
          {isReconcile
            ? "Invalidate restored sessions, approvals, and jobs, rotate credentials, and advance the recovery generation."
            : "Consume your one-time recovery code to set a new password and issue a replacement code."}
        </p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span aria-hidden="true">✕</span>
            <span>{error}</span>
          </div>
        )}

        {newCode ? (
          <>
            <div role="status" className="alert alert--success">
              <span aria-hidden="true">✓</span>
              <span>{reconcileSummary ?? "Password reset complete and replacement recovery code issued."}</span>
            </div>
            <RecoveryCodeBox code={newCode} heading="Replacement recovery code" />
            <div className="btn-row">
              <Link href="/login" className="btn btn--primary">
                Proceed to Sign In
              </Link>
            </div>
          </>
        ) : isReconcile ? (
          <form onSubmit={handleReconcile} className="form-stack" noValidate>
            <div className="field">
              <label htmlFor="reconcile-password" className="field-label">
                Restored Account Password
              </label>
              <input
                id="reconcile-password"
                name="password"
                type="password"
                autoComplete="current-password"
                className="field-input"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="reconcile-new-password" className="field-label">
                New Password
              </label>
              <input
                id="reconcile-new-password"
                name="newPassword"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="reconcile-confirm" className="field-label">
                Confirm New Password
              </label>
              <input
                id="reconcile-confirm"
                name="confirmPassword"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={confirmRevocation}
                onChange={(e) => setConfirmRevocation(e.target.checked)}
              />
              <span>Revoke all restored sessions, approvals, lab registrations, and queued jobs.</span>
            </label>

            {fieldError && (
              <p role="alert" className="field-error">
                ✕ {fieldError}
              </p>
            )}

            <div className="btn-row">
              <button type="submit" className="btn btn--primary" disabled={busy}>
                {busy ? "Reconciling…" : "Reconcile Installation"}
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleReset} className="form-stack" noValidate>
            <div className="field">
              <label htmlFor="recovery-code" className="field-label">
                One-Time Recovery Code
              </label>
              <input
                id="recovery-code"
                name="recoveryCode"
                type="password"
                autoComplete="off"
                className="field-input field-input--mono"
                value={recoveryCode}
                onChange={(e) => setRecoveryCode(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="recovery-new-password" className="field-label">
                New Password
              </label>
              <input
                id="recovery-new-password"
                name="newPassword"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="recovery-confirm" className="field-label">
                Confirm New Password
              </label>
              <input
                id="recovery-confirm"
                name="confirmPassword"
                type="password"
                autoComplete="new-password"
                className="field-input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>

            {fieldError && (
              <p role="alert" className="field-error">
                ✕ {fieldError}
              </p>
            )}

            <div className="btn-row">
              <button type="submit" className="btn btn--primary" disabled={busy}>
                {busy ? "Resetting…" : "Reset Password"}
              </button>
            </div>
          </form>
        )}

        <footer className="panel-footer">
          <Link href="/login">Back to Sign In</Link>
        </footer>
      </section>
    </main>
  );
}

export function AccountRecoveryPanel() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [password, setPassword] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [issuedCode, setIssuedCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getSessionState()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (active) setError(toErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleIssueCode(e: FormEvent) {
    e.preventDefault();
    setFieldError(null);
    setError(null);
    if (!session || session.state !== "authenticated") {
      setError("Sign in to issue a new recovery code.");
      return;
    }
    if (password === "") {
      setFieldError("Enter your current password to confirm recovery code rotation.");
      return;
    }
    setBusy(true);
    try {
      const grant = await reauthenticate(session.csrfToken, {
        password,
        purpose: "recovery_code_rotate",
        subject: {},
      });
      const res = await rotateRecoveryCode(session.csrfToken, grant.grantId);
      setPassword("");
      setIssuedCode(res.recoveryCode);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    if (!session) return;
    setBusy(true);
    setError(null);
    try {
      await logoutSession(session.csrfToken);
      const next = await getSessionState();
      setSession(next);
      setIssuedCode(null);
    } catch (err) {
      setError(toErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="main-content" className="shell-main shell-main--narrow">
      <section className="panel">
        <p className="panel-eyebrow">Account Security</p>
        <h1 className="panel-title">Account &amp; Recovery Code</h1>
        <p className="panel-subtitle">
          Issue a fresh one-time recovery code while signed in. Issuing a new code immediately revokes any previous
          unused code.
        </p>

        {error && (
          <div role="alert" className="alert alert--error">
            <span aria-hidden="true">✕</span>
            <span>{error}</span>
          </div>
        )}

        {session && session.state !== "authenticated" && (
          <>
            <div role="status" className="alert alert--warning">
              <span aria-hidden="true">▲</span>
              <span>Sign in first to manage your account recovery code.</span>
            </div>
            <div className="btn-row">
              <Link href="/login" className="btn btn--primary">
                Sign In
              </Link>
            </div>
          </>
        )}

        {session?.state === "authenticated" && (
          <>
            <dl className="meta-list">
              <dt>Researcher</dt>
              <dd>{session.user?.username}</dd>
              <dt>Session ID</dt>
              <dd>{session.sessionId ?? "—"}</dd>
            </dl>

            {issuedCode && (
              <>
                <div role="status" className="alert alert--success">
                  <span aria-hidden="true">✓</span>
                  <span>New recovery code issued. Your previous code is now invalid.</span>
                </div>
                <RecoveryCodeBox code={issuedCode} heading="Newly issued recovery code" />
              </>
            )}

            <h2 className="section-heading">Issue New Recovery Code</h2>
            <form onSubmit={handleIssueCode} className="form-stack" noValidate>
              <div className="field">
                <label htmlFor="rotate-password" className="field-label">
                  Current Password
                </label>
                <input
                  id="rotate-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  className="field-input"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-invalid={fieldError ? "true" : undefined}
                  required
                />
                <p className="field-help">Fresh password confirmation is required (purpose: recovery_code_rotate).</p>
              </div>

              {fieldError && (
                <p role="alert" className="field-error">
                  ✕ {fieldError}
                </p>
              )}

              <div className="btn-row">
                <button type="submit" className="btn btn--primary" disabled={busy}>
                  {busy ? "Issuing…" : "Issue New Recovery Code"}
                </button>
                <button type="button" className="btn btn--secondary" disabled={busy} onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            </form>
          </>
        )}
      </section>
    </main>
  );
}
