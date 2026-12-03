# MORN1NGST4R

MORN1NGST4R is an open-source workspace for security researchers to review evidence, verify findings, and prepare reports.

A scanner result or an AI suggestion starts as a candidate. The researcher decides what the evidence supports.

## Try the demo

The [live demo](https://morn1ngst4r-lab-demo.familiarpark10.chatgpt.site) uses a fictional lab case. Inspect the evidence, record a review decision, and download a Markdown report. The walkthrough runs in your browser with sample data. [Demo source](demo/).

## Run on your computer

The local app is tested on Linux. You need Git, `make`, Go (recommended 1.27.4), Node.js 24 with npm, and PostgreSQL 18 with its command-line tools on your `PATH`. You can try the browser demo on any platform without installing these tools.

Clone the repo and set up the app and its local database once.

```sh
git clone https://github.com/Adibayuluthfiansyah/MORN1NGST4R.git
cd MORN1NGST4R
make deps-web
make db-up
```

From the repo folder, run `make run-server` in one terminal and `make run-web` in another. Open [the local app](http://127.0.0.1:3000).

On first run, open [account setup](http://127.0.0.1:3000/bootstrap). Use the one-time setup secret from `$XDG_RUNTIME_DIR/morningstar/bootstrap-secret` and save the recovery code somewhere private. On later runs, use `make db-start` if the database is stopped, then start both terminals again.

## Get involved

- [Read the development guide](docs/development/getting-started.md) for troubleshooting, configuration, and tests.
- [Explore the Kiro specs](.kiro/specs/mvp/plan.md) to see the scope, decisions, and acceptance criteria.
- [Open an issue](https://github.com/Adibayuluthfiansyah/MORN1NGST4R/issues) for project feedback or a bug report. Keep credentials, target details, and real evidence private.

MORN1NGST4R is under active development. Use the local application only for assessments you are authorized to perform.

## License

The [Apache License 2.0](LICENSE) applies to project-authored material and does not relicense third-party material.
