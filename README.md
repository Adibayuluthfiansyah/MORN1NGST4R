# MORN1NGST4R

An AI-assisted security assessment platform for independent bug bounty hunters and security researchers. Its philosophy is evidence-driven assessment with human-verified findings. A scanner result or an AI hypothesis never becomes a verified vulnerability by itself.

License: Apache-2.0 (see `LICENSE`).

## Status

**M0–M7 are merged.** The Go API and worker, PostgreSQL persistence, and Next.js shell support scope and approval evaluation, local authentication, audit, evidence integrity, and job leases, fencing, cancellation, and maintenance. The worker's default runner refuses tool execution.

The M8 candidate remains in qualification. Its rootless Podman sandbox probe and disposable PostgreSQL-in-Docker probe are feasibility evidence. The sandbox and revocation gates still require verification through the product adapter. See the [development guide](docs/development/getting-started.md#m8-candidate) for the current boundary.

The MVP runs locally on Linux with a Go API, a separate worker process, and a Next.js frontend.

## Where to read

| What | Where |
| --- | --- |
| Product definition and requirements | `.kiro/steering/product.md`, `docs/PRD.md` |
| Security standards | `.kiro/steering/security.md` |
| Architecture and repository structure | `.kiro/steering/architecture.md`, `.kiro/steering/structure.md` |
| Technology decisions and versions | `.kiro/steering/tech.md` |
| Decision records and the source-of-truth hierarchy | `docs/decisions/` |
| Threat model | `docs/security/threat-model.md` |
| Feasibility evidence | `docs/security/feasibility/` |
| Implementation plan | `.kiro/specs/mvp/plan.md` |
| Running and testing the code | `docs/development/getting-started.md` |

## Checking the foundation

```
python3 scripts/validate-foundation.py
```

It checks the decision register, document references, milestone dependencies, the ignore rules and a scan for secrets and local paths. It needs Python 3 and Git.

## Agent skills

Contributors may use third-party agent skills as optional local tooling. They are installed locally, are git-ignored, and are not part of MORN1NGST4R. Building, running and testing the product does not need them. See `docs/development/agent-skills.md`.

## License and third-party material

The project is licensed under the Apache License 2.0 (`LICENSE`). That license covers the material this project authored. It does not relicense third-party material. Third-party agent skills are local-only development tooling. They are not committed, not redistributed and not part of the product.

## Safety

Use this project only against systems you own or are explicitly authorized to test. Never commit credentials, evidence, captured traffic or target data. `.gitignore` is set up to keep local data out of Git, and a pushed secret stays in Git history. Rotate any credential that is ever exposed.
