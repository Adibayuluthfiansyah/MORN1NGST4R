# MORN1NGST4R

MORN1NGST4R is a local workspace for documenting authorized security assessments. Set up a program and its scope, track candidate findings, review stored evidence, and export a Markdown report.

## Try it in your browser (no install)

The [`demo/`](demo/) folder is a self-contained evidence-review walkthrough. It runs entirely in the browser with fictional `.test` data and needs no Go, Node, PostgreSQL, or account.

```sh
cd demo
python3 -m http.server 8000
```

Open <http://127.0.0.1:8000>, click **Check evidence integrity**, record the human decision, then export the sample report. Any static file server works; do not open `index.html` directly with `file://`, because browsers block the module script.

This static demo is separate from the full local workspace below.

## Safety and scope

- Every value in this README is a reserved `.test` name. The demo never scans, resolves, or contacts a target.
- Recon imports a list you already have. It does not discover hosts or send requests.
- All services bind to `127.0.0.1`.
- Scanner and AI output are candidates. Only a human can mark a product finding Verified, and only with intact evidence and a validation record.

## Requirements

- Linux with a regular user session (the account setup needs `$XDG_RUNTIME_DIR`)
- Git and `make`
- Go 1.26 or newer (1.27.4 recommended)
- Node.js 24.15 or later in the 24.x series, with npm
- PostgreSQL 18 with `initdb`, `pg_ctl`, `postgres`, and `psql` on your `PATH`
- Headless Chromium only for `make test-db`

These requirements are for the full workspace. The browser-only demo above needs only Python 3 or another static file server.

## Install

Clone the repo and install the web dependencies. Run these commands as your regular user.

```sh
git clone https://github.com/Adibayuluthfiansyah/MORN1NGST4R.git
cd MORN1NGST4R
make deps-web
```

## Start with one command

From the repo folder:

```sh
make demo
```

`make demo` does everything for a local run:

- prepares the PostgreSQL 18 cluster on the first run and reuses it later,
- applies the database migrations,
- builds the Go API and the production web app,
- starts the API on `127.0.0.1:8080` and the web app on `127.0.0.1:3000`,
- waits until both answer, then prints the workflow URL.

Everything stays on loopback. The worker, the scanner, and the dispatcher are not started.

When it is ready it prints:

```text
demo: ready
demo:   workflow  http://127.0.0.1:3000/workflow
demo:   api       http://127.0.0.1:8080/api/v1/health/ready
demo:   first-run secret  /run/user/1000/morningstar/bootstrap-secret
demo:   read it with      cat "/run/user/1000/morningstar/bootstrap-secret"
demo: press Ctrl+C to stop
```

## Create your account (first run)

On the first run, open [account setup](http://127.0.0.1:3000/bootstrap). The page asks for a one-time secret. `make demo` prints its full path; read it in a second terminal (fish, bash, and zsh all accept the quoted path):

```sh
cat "$XDG_RUNTIME_DIR/morningstar/bootstrap-secret"
```

Then:

1. Paste the secret into **Bootstrap Secret**.
2. Choose a **username** and a **password**.
3. Click **Initialize Account**.
4. Save the recovery code it shows, privately. It is the only way to reset a lost password.

The secret is single-use and replaced at every start. It exists only while no account exists, is stored only as a hash, and is never printed, logged, or put in a URL.

If the file is absent, an account already exists. Use the [sign-in page](http://127.0.0.1:3000/login) with the username and password you created earlier.

## Five-minute walkthrough

After signing in, open [Workflow](http://127.0.0.1:3000/workflow). Every value below is a reserved `.test` name and never leaves your machine.

### 1. Program, target, and scope

1. **Program Name** `Demo Program`, **Description** `Authorized local walkthrough`. Keep the default policy URL and rules, then click **Create Program**. Expected: `Program "Demo Program" created`.
2. **Kind** `hostname`, **Target Value** `app.example.test`, then click **Register Target**. Expected: `Target "app.example.test" registered`.
3. **In-Scope Pattern** `app.example.test`, **Allowed Ports** `443`, then click **Publish Scope Version**. Expected: `Scope version v1 published` and a `Scope v1` card.

### 2. Assessment and target validation

1. Click **2. Assessment**.
2. **Assessment Name** `Demo Run`, tick the `app.example.test` target, then click **Create Draft Assessment**. Expected: `Draft assessment "Demo Run" created`.
3. Click **Record Target Validation** with the default `standard` attestation and port `443`. Expected: a notice starting with `Target validation recorded`.

### 3. Recon preview and save

1. Click **3. Recon & Assets**, pick `Demo Run` under **Recon Assessment**.
2. Set **Root Domain** to `app.example.test`.
3. Click **Load Subdomain List From File** and choose [`demo/subdomains.txt`](demo/subdomains.txt), or paste its lines.
4. The preview must show:
   - `Valid Deduplicated Observations (2)`: `api.app.example.test`, `www.app.example.test`
   - `Duplicate Lines (1)`: `API.app.example.test`
   - `Per-Line Errors (2)`: `http://not-a-host` (invalid syntax), `outside.example.test` (outside the root domain)

   Nothing is saved yet.
5. Click **Save Observations**. Expected: `Saved 2 observations.`
6. Reload the page, return to step 3, and confirm both hosts remain in the program asset inventory.

### 4. Evidence, human verification, and report

1. Click **4. Findings & Review**. Paste `Signed-in account sees LAB-ITEM-01 in the catalog.` into **Evidence text**, click **Save Evidence**, and confirm the stored evidence shows `integrity: unchecked`. Click **Verify Integrity**. Expected: `Integrity check recorded: match.`
2. Tick the evidence checkbox. **Finding Title** `Inventory item visible without sign-in`, **Registered Target** `app.example.test`, **Description** `The stored response shows a catalog item while signed out.`, then click **Create Candidate Finding**. Expected: `Finding "Inventory item visible without sign-in" recorded as draft`.
3. Select the finding, click **Submit for Review**, then set **Review Outcome** to `awaiting_human_verification` and click **Save Review Outcome**.
4. Keep the evidence checked, choose **Manual review** and **Reproduced**, then click **Record Validation**. Expected: `Validation recorded (reproduced).`
5. Click **Mark Verified (Human)**. Expected: `Finding marked Verified by human researcher.` and the finding status becomes `verified`. This human action is the only way a finding becomes Verified.
6. Click **5. Report & Export**, **Create Draft Report**, **Generate Markdown**, **Finalize Report**, then **Preview Markdown** or **Download Markdown**. The **Confirmed** section includes only findings a human marked Verified.

### Optional: Discover from a prepared source

`Discover from Source` reads one operator-prepared file per program, `<programId>.txt`, from the directory named by `MORNINGSTAR_INVENTORY_SOURCE_DIR`. The default is `.local/demo-inventory`.

Find the program id:

```sh
psql -h "${XDG_DATA_HOME:-$HOME/.local/share}/morningstar/pg-run" -d morningstar \
  -Atc "select id, name from morningstar.programs order by created_at desc;"
```

Write the file (replace `<PROGRAM_ID>`), then use **Discover from Source** instead of the file upload:

```sh
mkdir -p .local/demo-inventory
printf '%s\n' api.app.example.test www.app.example.test \
  > ".local/demo-inventory/<PROGRAM_ID>.txt"
```

The source is read on demand; no restart is needed. A missing or unsafe file shows a clear "no offline inventory source" message and leaves nothing to save.

**Current MVP limits.** Evidence entry accepts text up to 16 KiB. Recon imports save observations from an existing list. AI provider analysis and automated scanning are still in development.

## Stop the demo

Press Ctrl+C in the `make demo` terminal. It stops the API and the web app. PostgreSQL is stopped as well when `make demo` started it, and left running when it was already up.

## Restart or update

Run `make demo` again. It reuses the existing cluster and its data, so there is no reset and no second account setup. After pulling changes, run `make deps-web`; `make demo` rebuilds the API and web app and applies new migrations.

## Reset the local data

Stop the demo with Ctrl+C, then remove the local `morningstar` trees:

```sh
make db-stop
rm -rf \
  "${XDG_DATA_HOME:-$HOME/.local/share}/morningstar" \
  "${XDG_STATE_HOME:-$HOME/.local/state}/morningstar" \
  "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/morningstar"
```

The next `make demo` starts from an empty database and asks for account setup again. If you set `MORNINGSTAR_PG_BASE` or the `XDG_*` variables, remove the `morningstar` tree under those paths instead. No Make target deletes data automatically. Source files, Git, and every other service are never touched.

## Run the services manually

Use two terminals instead of one command:

```sh
make db-up                 # first time only: create and start the cluster
make db-start              # later: start the existing cluster
make db-migrate            # with PostgreSQL running
make build-go && make build-web
make run-server            # terminal 1: Go API on 127.0.0.1:8080
make run-web               # terminal 2: web dev server on 127.0.0.1:3000
make db-stop               # stop PostgreSQL
```

## Verify the build

```sh
make deps-web   # once, for the web toolchain and documentation validators
make test       # Go and web test suites
make test-db    # integration tests; needs PostgreSQL 18 and headless Chromium
make validate   # documentation and OpenAPI validators
```

`make test` does not run `make test-db`. A skipped test is not a pass: a missing PostgreSQL 18 or Chromium environment is a failed verification, not an excuse. `make test-db` uses a throwaway PostgreSQL cluster and a real headless Chromium; it never contacts a target.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `503 recovery_required` or `/bootstrap` refuses to load | Leftover recovery marker from a different database. Reset the local data manually (see above). |
| `setup_unavailable` | `$XDG_RUNTIME_DIR` is unset. Start the demo from a normal login session, not a stripped-down shell or a bare service. |
| `127.0.0.1:3000` or `127.0.0.1:8080 is already in use` | Another process holds the port. Stop it, then retry. `make demo` never stops a process it did not start. |
| `PostgreSQL 18 is required` | Install PostgreSQL 18 and put `initdb`, `pg_ctl`, `postgres`, and `psql` on `PATH`. |
| Go or Node version errors | `go version` must be 1.26 or newer and `node --version` must be 24.15 or newer in the 24.x series. `make deps-web` installs the pinned web dependencies. |
| `make test-db` fails before running a test | Install headless Chromium and PostgreSQL 18. Both are required; the test command fails instead of skipping. |
| The browser-only demo shows a blank page or blocks the script | Open it through an HTTP server as shown above, not through `file://`. |
| `make demo` takes a long time on the first run | It builds the Go API and the production web app and applies migrations once. Later runs reuse the build and the database. |
| The bootstrap secret file does not exist | An account already exists. Sign in instead, or reset the local data manually for a clean start. |

## Local data locations

| Data | Location |
| --- | --- |
| PostgreSQL cluster, socket, evidence | `$XDG_DATA_HOME/morningstar` (default `~/.local/share/morningstar`) |
| Recovery marker | `$XDG_STATE_HOME/morningstar` (default `~/.local/state/morningstar`) |
| Bootstrap secret (first run only) | `$XDG_RUNTIME_DIR/morningstar` (default `/run/user/<uid>/morningstar`) |

All three are user-only (`0700`) and are never committed. For the full development workflow, see the [local setup guide](docs/development/getting-started.md#prerequisites).

The [Apache License 2.0](LICENSE) applies to project-authored material and does not relicense third-party material.