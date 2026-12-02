# Cloudflare deployment

Production Workers are deployed from this repository through Cloudflare Workers
Builds. Preview builds remain disabled.

## Production targets

| Target | Worker | Wrangler configuration |
| --- | --- | --- |
| `qsl` | `qsl-pr-reviewer` | `wrangler.qsl.toml` |
| `gdei` | `gdei-pr-reviewer` | `wrangler.gdei.toml` |
| `pigbibi` | `pigbibi-pr-reviewer` | `wrangler.pigbibi.toml` |
| `qsl-opencode` | `qsl-opencode-pr-reviewer` | `wrangler.qsl-opencode.toml` |
| `gdei-opencode` | `gdei-opencode-pr-reviewer` | `wrangler.gdei-opencode.toml` |
| `pigbibi-opencode` | `pigbibi-opencode-pr-reviewer` | `wrangler.pigbibi-opencode.toml` |
| `qsl-gemini` | `qsl-gemini-pr-reviewer` | `wrangler.qsl-gemini.toml` |
| `gdei-gemini` | `gdei-gemini-pr-reviewer` | `wrangler.gdei-gemini.toml` |
| `pigbibi-gemini` | `pigbibi-gemini-pr-reviewer` | `wrangler.pigbibi-gemini.toml` |

The deploy command must run through the guard:

```sh
npx --yes --package wrangler@4.167.0 -- node adapters/cloudflare-workflow/deploy_guard.mjs <target>
```

Cloudflare Builds must use that exact pinned Wrangler invocation. Direct `wrangler deploy`
or an unpinned Wrangler version is not an approved production path.

## Promotion boundary

Merging an approved pull request into `main` triggers any Cloudflare Workers
Builds connected to `main`. To separate code integration from per-organization
production rollout (canary `pigbibi`, then promote `gdei` and `qsl`
independently), prefer the manual per-target workflow
(`.github/workflows/deploy-worker.yml`) backed by per-target GitHub Environments
with required reviewer approval, and disable direct `main` auto-deploy on
Workers Builds once Environments are configured.

Before merge or production promotion:

1. The change must pass the repository's required checks.
2. The target Cloudflare account, expected account, GitHub App, and optional
   Gemini project must match the target-specific configuration.
3. Required secrets must already exist on the target Worker.
4. The deployment must use `deploy_guard.mjs` without `--allow-bootstrap`.

The `--allow-bootstrap` option is restricted to an explicitly approved initial
setup and is not a normal deployment path.

## Configuration ownership

- Runtime variables and bindings are repository-managed in the corresponding
  Wrangler file, except identifiers that policy requires Cloudflare to manage.
- Secret values and real account or installation identifiers are
  Cloudflare-managed and must never be committed.
- The guarded deploy preserves dashboard-managed runtime variables while
  applying repository-managed variables and bindings.
- The deploy guard is authoritative for account targeting, required variables,
  project identity, and required secret presence.

## Credential policy

- Use a dedicated GitHub App and dedicated provider credential for each account
  boundary. Do not reuse credentials across QSL, Gdei, and Pigbibi.
- Store `GITHUB_WEBHOOK_SECRET`, `GITHUB_APP_PRIVATE_KEY`, provider API keys,
  and service-account JSON only as Cloudflare Worker secrets.
- Gemini Agent Platform service accounts must belong to the configured project
  and have only the permissions required to invoke the selected model.
- Prefer short-lived workload identity when Cloudflare can provide an auditable,
  narrowly scoped federation path. Until then, a service-account key is an
  explicit operational exception: keep it account-specific, monitor its use,
  record only non-secret key metadata, and rotate it after suspected exposure,
  ownership changes, or privilege changes.
- Never print secret values in build output, workflow logs, issue comments, or
  deployment evidence.
