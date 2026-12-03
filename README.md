# MORN1NGST4R

## Requirements

- Linux
- Git and `make`
- Go 1.26 or newer (1.27.4 recommended)
- Node.js 24.15 or newer in the 24.x series, with npm
- PostgreSQL 18 with `initdb`, `pg_ctl`, `postgres`, and `psql` on your `PATH`

## Run locally

Clone the repo and set up the app and its local database once.

```sh
git clone https://github.com/Adibayuluthfiansyah/MORN1NGST4R.git
cd MORN1NGST4R
make deps-web
make db-up
```

From the repo folder, run `make run-server` in one terminal and `make run-web` in another. Open [the local app](http://127.0.0.1:3000).

On first run, open [account setup](http://127.0.0.1:3000/bootstrap). Use the one-time setup secret from `$XDG_RUNTIME_DIR/morningstar/bootstrap-secret` and save the recovery code somewhere private. On later runs, use `make db-start` if the database is stopped, then start both terminals again.

For troubleshooting, see the [local setup guide](docs/development/getting-started.md#prerequisites).

The [Apache License 2.0](LICENSE) applies to project-authored material and does not relicense third-party material.
