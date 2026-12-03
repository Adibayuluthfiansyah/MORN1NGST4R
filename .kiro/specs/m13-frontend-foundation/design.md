# M13 Frontend Foundation — Design Specification (Lucifer Morningstar Theme)

Status: Draft awaiting owner approval before UI implementation (M13, `.kiro/specs/mvp/plan.md`).

## 1. Visual Identity & Aesthetic Direction

MORN1NGST4R adopts an original **Lucifer Morningstar** noir visual identity tailored for an evidence-driven security assessment workstation:

- **Atmosphere:** Nocturnal obsidian canvas (`#0B0A0D`), layered charcoal surfaces (`#151319` / `#1E1B24`), warm ivory typography (`#F3EDE2`), restrained deep burgundy (`#8C1D35`) for primary actions, and antique gold (`#C9A25B`) for subtle architectural accents, hairlines, and focus emphasis.
- **Editorial restraint:** High-contrast, low-noise, single-column focus for authentication and recovery flows. No decorative gradients behind body text, no animated glow gimmicks, no low-contrast placeholder-only labels.
- **Clarity in dark mode:** Forms remain immediately scannable—every input uses a dedicated recessed surface (`--color-surface-input`), a WCAG-compliant interactive border (`--color-border-strong`), explicit visible `<label>` elements, and high-contrast focus rings (`--color-focus-ring`).
- **Accessibility by construction:** Every text pair meets or exceeds **WCAG 2.1 AA (4.5:1)**; every interactive border and focus ring meets or exceeds **3.0:1**. Status indicators (`success`, `warning`, `error`, `checking`) ALWAYS pair color with an explicit text label and a distinct symbol/icon so meaning never depends on color alone.
- **Zero runtime font fetches:** Strict CSP (`default-src 'self'`, `font-src 'self'`, `connect-src 'self'`). All typography resolves exclusively through locally installed fonts and deterministic system fallbacks—never Google Fonts or external CDNs.

---

## 2. Color Token Table (Centralized CSS Custom Properties)

All tokens are defined once on `:root` in `apps/web/app/globals.css`. Components reference semantic tokens only (e.g., `var(--color-text-primary)`, `var(--color-action-primary)`). Pages must never redeclare or hardcode hex values.

| CSS Variable | Hex | Role & Usage Examples |
| --- | --- | --- |
| `--color-bg-canvas` | `#0B0A0D` | Root obsidian page canvas (`html`, `body`). |
| `--color-surface-primary` | `#151319` | Charcoal primary cards, auth panels, top shell bar. |
| `--color-surface-elevated` | `#1E1B24` | Raised panels, recovery-code reveal box, modal/drawer containers. |
| `--color-surface-input` | `#100E14` | Recessed text/password input backgrounds for clear field depth. |
| `--color-border-subtle` | `#2E2936` | Decorative hairline dividers, card edges, shell bottom rule. |
| `--color-border-strong` | `#6E647B` | Interactive control borders (inputs, secondary buttons) meeting 3:1 non-text contrast. |
| `--color-border-accent` | `#C9A25B` | Antique gold hairline accent (active nav indicator, brand rule, recovery-code frame). |
| `--color-text-primary` | `#F3EDE2` | Warm ivory headings, body copy, button labels, input values. |
| `--color-text-secondary` | `#B9AF9F` | Helper text, field descriptions, subtitles, metadata labels. |
| `--color-text-muted` | `#92897B` | Footnotes, timestamps, secondary captions (still >= 4.5:1 AA on canvas/charcoal). |
| `--color-accent-gold` | `#C9A25B` | Brand wordmark accent, eyebrow labels, link accents, icons. |
| `--color-accent-gold-hover` | `#DCB772` | Hover state for antique gold links/accents. |
| `--color-action-primary` | `#8C1D35` | Deep burgundy primary CTA buttons (Sign In, Initialize Account, Reset Password, Issue Recovery Code). |
| `--color-action-primary-hover` | `#A62441` | Hover/active state for primary burgundy buttons. |
| `--color-action-primary-text` | `#F3EDE2` | Ivory label on primary burgundy buttons. |
| `--color-action-secondary` | `#231E29` | Secondary action buttons (Cancel, Copy Code, Sign Out, Secondary navigation actions). |
| `--color-action-secondary-hover` | `#2F2837` | Hover state for secondary buttons. |
| `--color-action-secondary-text` | `#F3EDE2` | Ivory label on secondary buttons. |
| `--color-disabled-bg` | `#1B1820` | Disabled button/input background. |
| `--color-disabled-text` | `#6F6878` | Disabled button/input text. |
| `--color-focus-ring` | `#E2BE74` | High-visibility antique gold keyboard focus outline (`2px solid`, `2px` offset). |
| `--color-status-success-bg` | `#112219` | Success alert/badge background (e.g., Backend ready, Account initialized). |
| `--color-status-success-text` | `#7BD8A2` | Success text & checkmark icon (`✓`). |
| `--color-status-success-border` | `#26593C` | Success container border. |
| `--color-status-warning-bg` | `#241B0E` | Warning banner/badge background (e.g., Recovery required, One-time code notice). |
| `--color-status-warning-text` | `#E7B963` | Warning text & warning icon (`▲`). |
| `--color-status-warning-border` | `#6B4E1B` | Warning container border. |
| `--color-status-error-bg` | `#281117` | Error banner/field feedback background (e.g., Invalid credentials, Backend unreachable). |
| `--color-status-error-text` | `#F28B9A` | Error text & error icon (`✕`). |
| `--color-status-error-border` | `#7A2538` | Error container border and invalid field border. |

---

## 3. WCAG 2.1 AA Contrast Verification

Computed deterministically using the WCAG 2.1 relative luminance formula (`(L1 + 0.05) / (L2 + 0.05)`):

| Foreground Token | Background Token | Measured Ratio | Requirement | Result |
| --- | --- | ---: | --- | --- |
| `--color-text-primary` (`#F3EDE2`) | `--color-bg-canvas` (`#0B0A0D`) | **16.95:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-primary` (`#F3EDE2`) | `--color-surface-primary` (`#151319`) | **15.82:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-primary` (`#F3EDE2`) | `--color-surface-elevated` (`#1E1B24`) | **14.56:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-primary` (`#F3EDE2`) | `--color-surface-input` (`#100E14`) | **16.46:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-secondary` (`#B9AF9F`) | `--color-bg-canvas` (`#0B0A0D`) | **9.12:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-secondary` (`#B9AF9F`) | `--color-surface-primary` (`#151319`) | **8.51:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-secondary` (`#B9AF9F`) | `--color-surface-elevated` (`#1E1B24`) | **7.84:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-muted` (`#92897B`) | `--color-bg-canvas` (`#0B0A0D`) | **5.72:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-text-muted` (`#92897B`) | `--color-surface-primary` (`#151319`) | **5.34:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-action-primary-text` (`#F3EDE2`) | `--color-action-primary` (`#8C1D35`) | **7.69:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-action-primary-text` (`#F3EDE2`) | `--color-action-primary-hover` (`#A62441`) | **6.11:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-action-secondary-text` (`#F3EDE2`) | `--color-action-secondary` (`#231E29`) | **13.98:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-action-secondary-text` (`#F3EDE2`) | `--color-action-secondary-hover` (`#2F2837`) | **12.18:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-accent-gold` (`#C9A25B`) | `--color-bg-canvas` (`#0B0A0D`) | **8.28:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-accent-gold` (`#C9A25B`) | `--color-surface-primary` (`#151319`) | **7.73:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-status-success-text` (`#7BD8A2`) | `--color-status-success-bg` (`#112219`) | **9.62:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-status-warning-text` (`#E7B963`) | `--color-status-warning-bg` (`#241B0E`) | **9.30:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-status-error-text` (`#F28B9A`) | `--color-status-error-bg` (`#281117`) | **7.55:1** | >= 4.5:1 (AA normal text) | PASS |
| `--color-focus-ring` (`#E2BE74`) | `--color-bg-canvas` (`#0B0A0D`) | **11.14:1** | >= 3.0:1 (AA non-text UI) | PASS |
| `--color-focus-ring` (`#E2BE74`) | `--color-surface-primary` (`#151319`) | **10.40:1** | >= 3.0:1 (AA non-text UI) | PASS |
| `--color-border-strong` (`#6E647B`) | `--color-surface-primary` (`#151319`) | **3.31:1** | >= 3.0:1 (AA non-text UI) | PASS |
| `--color-border-strong` (`#6E647B`) | `--color-surface-input` (`#100E14`) | **3.44:1** | >= 3.0:1 (AA non-text UI) | PASS |
| `--color-disabled-text` (`#6F6878`) | `--color-disabled-bg` (`#1B1820`) | **3.28:1** | >= 3.0:1 (disabled legibility) | PASS |

**Non-color status contract:** Every status pill and alert banner renders an explicit icon (`aria-hidden="true"`) + text label:
- Ready / Success: `✓` + `"Backend ready"` / `"Account initialized"`
- Warning / Recovery required: `▲` + `"Recovery required"` / `"Store this code once"`
- Error / Unreachable: `✕` + `"Backend unreachable"` / `"Authentication failed"`
- Checking / Pending: `◌` + `"Checking backend…"`

---

## 4. Typography Tokens (Zero Runtime Font Fetch)

Local font inventory on the Linux x86_64 baseline host (`fc-list`) includes `Inter`, `Adwaita Sans`, `DejaVu Sans`, `DejaVu Serif`, `FiraCode Nerd Font Mono`, `CaskaydiaMono Nerd Font`, `Adwaita Mono`, and `DejaVu Sans Mono`. `Cormorant Garamond` and `Geist` are listed first in the local CSS stack so if installed locally on a workstation they are used automatically, falling back cleanly to verified installed local fonts without any network request.

| Token | Value | Purpose |
| --- | --- | --- |
| `--font-display` | `"Cormorant Garamond", "Iowan Old Style", "Palatino Linotype", Georgia, "DejaVu Serif", serif` | Brand wordmark (`MORN1NGST4R`), page titles (`h1`), section headers (`h2`). |
| `--font-sans` | `"Geist", "Inter", "Adwaita Sans", "DejaVu Sans", system-ui, -apple-system, sans-serif` | All UI copy, form labels, inputs, buttons, navigation, and alerts. |
| `--font-mono` | `"Geist Mono", "FiraCode Nerd Font Mono", "Adwaita Mono", "DejaVu Sans Mono", ui-monospace, monospace` | Recovery codes, bootstrap secret inputs, request IDs, endpoint/status codes. |

### Type Scale

| Role | CSS Variable | Size | Weight | Line Height | Letter Spacing |
| --- | --- | --- | --- | --- | --- |
| Display / Wordmark | `--text-display` | `clamp(1.75rem, 2.6vw, 2.25rem)` | `600` | `1.15` | `0.06em` |
| Page Heading (`h1`) | `--text-h1` | `1.5rem` (`24px`) | `600` | `1.25` | `0.02em` |
| Section Heading (`h2`) | `--text-h2` | `1.125rem` (`18px`) | `600` | `1.35` | `0.01em` |
| Body | `--text-body` | `0.9375rem` (`15px`) | `400` | `1.55` | `0` |
| Label / Control | `--text-label` | `0.875rem` (`14px`) | `500` | `1.4` | `0.01em` |
| Caption / Helper | `--text-caption` | `0.8125rem` (`13px`) | `400` | `1.45` | `0.01em` |
| Technical Mono | `--text-mono` | `0.875rem` (`14px`) | `500` | `1.5` | `0.04em` |

---

## 5. Layout, Spacing & Component Application Patterns

### 5.1 Application Shell
- **Top bar:** Full-width `--color-surface-primary` with `1px solid var(--color-border-subtle)` bottom border and a `2px` antique gold top accent line (`--color-border-accent`). Contains the `MORN1NGST4R` display wordmark, compact navigation links (when signed in: Overview, Account & Recovery, Sign Out), and the live `ApiStatus` pill (`role="status"`).
- **Main workspace:** Centered container (`max-width: 56rem` for authenticated shell, `max-width: 28rem` for focused auth cards), generous outer breathing room (`padding: 2rem 1.25rem`).
- **Skip link:** First focusable element (`Skip to main content`) visually hidden until `:focus-visible`, styled with `--color-focus-ring`.

### 5.2 Authentication, Bootstrap, Recovery & Code Rotation Forms
- Single-column charcoal card (`--color-surface-primary`), `1px solid var(--color-border-subtle)`, subtle `1px` top gold rule, `border-radius: 6px`, `padding: 1.75rem`.
- **Auth routes covered in M13:**
  - `/bootstrap` (`POST /api/v1/setup/account`): username, password, confirm password, bootstrap secret (`--font-mono`, masked by default), displays one-time recovery code once in an elevated `--color-surface-elevated` box framed in `--color-border-accent` with explicit warning banner (`▲ Save this recovery code now. It is shown once.`).
  - `/login` (`POST /api/v1/session/login`): username, password, link to `/recovery` for password reset.
  - `/recovery` (`POST /api/v1/recovery/reset` and `POST /api/v1/system/recovery/reconcile` when `GET /api/v1/session` reports `recovery_required`): shows the exact mode required by server state.
  - `/account` (signed-in screen, `TD-M4-01`): shows active researcher identity, password change (`POST /api/v1/account/password`), and **Issue New Recovery Code** flow (fresh password re-authentication grant via `POST /api/v1/session/reauthenticate` → `POST /api/v1/account/recovery-code`), revealing the new one-time code once and warning that the previous code is immediately invalidated.

### 5.3 Field Validation & Error Messages
- Every input has an explicit `<label htmlFor="...">` in `--color-text-primary`, optional helper text in `--color-text-secondary`, and `min-height: 44px`.
- Invalid fields set `aria-invalid="true"`, `aria-describedby="<id>-error"`, border color `--color-status-error-border`, and render an inline message (`✕ <reason>`) in `--color-status-error-text`.
- Form-level errors render in a `role="alert"` container using `--color-status-error-bg`, `--color-status-error-border`, and `--color-status-error-text` with a `✕` prefix. Server error codes are mapped to clear, actionable user messages without echoing tokens, passwords, bootstrap secrets, or recovery codes.

### 5.4 Keyboard Focus
- `:focus-visible` applies `outline: 2px solid var(--color-focus-ring); outline-offset: 2px;` on every link, button, input, and summary control. Never suppress focus outlines (`outline: none` is forbidden without the custom ring).

### 5.5 Mobile Layout (`<= 640px`, verified at `375x812`)
- Shell header wraps cleanly into two rows (brand + status pill on row 1, nav links on row 2) with zero horizontal overflow (`overflow-x: clip`).
- Auth cards fill viewport width (`padding: 1.25rem`) with full-width primary buttons (`min-height: 44px`).
- Recovery code display wraps cleanly with `overflow-wrap: anywhere` inside `--font-mono` so long segmented codes never break mobile layout.

---

## 6. M13 Security & Contract Boundaries (Implemented After Approval)

1. **P-43 Generated Client (after `G-openapi`):** Replace hand-written `apps/web/services/health.ts` with the generated TypeScript client (`openapi-typescript` + `openapi-fetch`) targeting same-origin `/api/v1/*` rewrites.
2. **Nonce CSP & Framing Denial (`apps/web/proxy.ts`):** Per-request cryptographic nonce CSP (`default-src 'self'`, `script-src 'self' 'nonce-<n>'`, `style-src 'self'`, `font-src 'self'`, `img-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. Zero application inline scripts; zero `dangerouslySetInnerHTML`.
3. **T-57 Sibling-Port Cookie Hardening:** Detect and guard against a planted `ms_session` or `ms_anon` cookie from a sibling localhost port during public/auth flows (`__Host-` / path/cookie hygiene + explicit recovery/clear guidance when Go rejects a shadowed cookie).
4. **Browser Verification (D-79, TD-M4-04):** Real Next.js server (`next build && next start -H 127.0.0.1`) proxying `/api/v1/*` to the real Go server, recording exact `Host` and `Origin` observed by Go, proving framing denial, and repeating both M4 browser regressions in headless Chromium and Firefox.
