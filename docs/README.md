# Documentation

MORN1NGST4R has merged M0–M7. The [development guide](development/getting-started.md) covers the current implementation and the M8 candidate. The documents below describe the product requirements, decision history, and technical design.

## Where to start

| If you want | Read |
| --- | --- |
| The product requirements | `PRD.md` |
| The threat model | `security/threat-model.md` |
| The decisions and their order of authority | `decisions/README.md` |
| The database design | `design/database/README.md` |
| The API contract | `design/api/README.md` and `design/api/openapi.yaml` |
| The open design questions and their status | `design/dq-decisions.md` |
| How the design was cross-checked | `design/design-consistency-review.md` |
| Evidence that the sandbox and egress ideas work on one host | `security/feasibility/` |
| Version and behavior checks of the chosen technologies | `development/tech-verification/` |
| Which documents are public and why | `development/documentation-inventory.md` |
| How to run and test the current code | `development/getting-started.md` |

The steering files (`../.kiro/steering/`) are the authoritative product, security, architecture, structure and technology statements. The implementation plan is `../.kiro/specs/mvp/plan.md`.

## Layout

```text
docs/
├── README.md
├── PRD.md
├── decisions/            owner decision records, pending/ holds proposals and applied-proposal history
├── design/
│   ├── database/         schema design, ERDs, dictionary, migrations, recovery generation
│   ├── api/              OpenAPI contract and endpoint specification
│   ├── dq-decisions.md
│   └── design-consistency-review.md
├── development/
│   ├── tech-verification/
│   ├── agent-skills.md
│   ├── getting-started.md
│   └── documentation-inventory.md
└── security/
    ├── threat-model.md
    └── feasibility/
```

## Status words

"Decided" records an approved decision. "Proposed" records a recommendation pending approval. Implementation and test evidence are recorded separately in the milestone plan and the cited test or feasibility records.

## Checks

`python3 scripts/validate-foundation.py` and `python3 scripts/validate-design.py` check the documents for consistency. They do not prove that the design is secure, and the OpenAPI file is not validated against the official OpenAPI 3.1 schema (see `design/api/README.md`).
