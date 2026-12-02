# Contributing

Thanks for contributing to `CodeGovernanceLab/AiPrReviewer`.

## Development workflow

1. Branch from the current `main` commit using a short prefix such as
   `feat/`, `fix/`, `docs/`, `refactor/`, `test/`, `security/`, or
   `chore/`.
2. Keep each pull request focused and avoid mixing deployment or credential
   changes with source-code changes.
3. Run the local verification commands before pushing:

```sh
npm test
find packages/review-core adapters/cloudflare-workflow adapters/local-cli \
  -type f -name '*.mjs' -print0 | xargs -0 -n1 node --check
```

## Pull request requirements

- Use English Conventional Commit titles such as `feat`, `fix`, `docs`,
  `refactor`, `test`, `security`, `chore`, `perf`, or `ci`.
- Complete every section in `.github/pull_request_template.md`, including the
  exact verification commands and observed results.
- Changes to review-core, adapters, workflows, authentication, provider
  routing, deployment guards, or security controls are high risk. They require
  current-head review evidence and the repository governance clearance required
  by the risk gate.
- Do not weaken fail-closed behavior, reviewer identity checks, commit-SHA
  binding, webhook verification, or least-privilege permissions without an
  explicit migration rationale.
- Never include real credentials, service-account JSON, private account IDs,
  personal paths, or internal operational notes.

## Deployment boundary

Merging source code does not authorize deployment, secret rotation, GitHub App
permission changes, or Cloudflare/Google Cloud account changes. Perform those
operations separately with the deployment guard and the relevant account
approval.
