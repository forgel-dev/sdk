# FORGEL.md

Native project instructions for sdk. Forgel reads this file first, then
`AGENTS.md`.

## Repository

Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract, with no runtime dependencies beyond the Python standard library.

The repository holds one installable Python package whose only runtime
requirement is the Python standard library; it builds and installs without
network access. Client capabilities over the daemon API are added later. Keep
this summary current when the structure changes.

## Rules

- This repository belongs to a Forgel project; changes go through the project
  workflow.
- Recorded assumptions and change reports live in the project control
  repository.
- Autonomy: finish reversible pre-release work without asking, record
  assumptions, and stop only for a material fork, an irreversible or
  production action, or missing access.
