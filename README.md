# AiPrReviewer

Zero-VPS, universal AI PR reviewer built with a platform-agnostic `review-core` and interchangeable adapters:

- **Cloudflare Workflows (`adapters/cloudflare-workflow/`)**: OpenCode primary deployments with DeepSeek fallback across 2 Cloudflare accounts, with zero per-repo workflow files.
- **Mac mini / Local CLI (`adapters/local-cli/`)**: private repository reviewer using the same trusted-receipt and provider-quorum rules as the Worker.

## Review route

Codex and Claude subscription reviewers are opt-in only. Set `CODEX_REVIEW_ENABLED=true`
or `CLAUDE_REVIEW_ENABLED=true` to enable one; unset or `false` keeps it off. `auto` is
not a valid value and fails closed.

Reviewers use their GitHub App identity to deduplicate work on the same commit.
The merge gate decides the risk tier and required approvals. Without a trusted
tier, the adapters conservatively request two independent reviewers. A model
pair under one bot still supplies one receipt. A subscription activity signal
can delay dispatch only for an enabled provider. It cannot certify coverage.

```toml
[vars]
AI_REVIEW_PROVIDER = "opencode"
AI_REVIEW_PROVIDER_ROLE = "primary"
OPENCODE_MODEL = "glm-5.3"
DEEPSEEK_MODEL = "deepseek-flash"
REVIEWER_LOGIN = "qsl-ai-reviewer[bot]"
```

OpenCode uses `OPENCODE_BASE_URL` (default
`https://opencode.ai/inference/go/openai/v1/chat/completions`) and requires
`OPENCODE_MODEL`; there is no default model. A model name containing `deepseek` is
rejected so the primary and fallback remain distinct model families. Requests send
`User-Agent: pr-reviewer/1.0` and a stable
`x-opencode-session: ses_<sha256(repo|pr|head)[0:24]>` header.

```sh
wrangler secret put OPENCODE_API_KEY -c wrangler.<org>.toml
wrangler secret put DEEPSEEK_API_KEY -c wrangler.<org>.toml
```

Each organization runs a single unified Worker (`qsl`, `gdei`, `pigbibi`, `cgl`)
that fails over from OpenCode to DeepSeek in-process using
`REVIEW_HEALTH_KV` cooldown tracking. The legacy standalone `*-opencode-pr-reviewer`
Workers have been retired.

### When every provider fails

The chain tries providers in `REVIEW_PROVIDER_ORDER` order (configured as opencode, deepseek) and skips any provider without credentials. A quota, auth, rate-limit or 5xx
failure marks that provider down in `REVIEW_HEALTH_KV` and moves to the next one. A
provider already marked down is skipped until its cooldown ends. A transient failure
(timeout, 5xx, network: `provider_unavailable`) cools down for 10 minutes. Quota and auth
failures cool down longer: OpenCode until 00:05 UTC the next day (at least one hour),
DeepSeek six hours. The 15-minute cron checks the DeepSeek balance and
marks DeepSeek up again whenever the balance is available.

Each reviewer keeps its own health map under `review_health:v1:<REVIEWER_LOGIN>`, so
Workers that share one KV namespace but hold different provider keys do not mark a
provider down for each other.

Public PR comments show review findings and coverage. They withhold the
configured provider, model names, quota errors, and retry schedule in both
the visible text and machine-readable metadata. Internal workflow results
retain diagnostics. Native third-party GitHub Apps control their own comments.

An unavailable service posts a pending status. A reviewer can retry once the
service recovers. A completed attempt, even with partial coverage or fallback,
suppresses repeat billing by that bot on the same commit. Incomplete work
cannot supply a second independent vote. A new commit requires fresh evidence.

To mark verified false-positive findings as resolved on the current head without blocking
merge gates, an authorized repository owner can comment:

```text
@<reviewer> dismiss <reason>
@<reviewer> dismiss file:path/to/file.test.tsx <reason>
```

When `REVIEW_OWNER_LOGINS` (comma-separated logins) is set, only those non-bot logins may
dismiss findings; otherwise only non-bot comments with GitHub `author_association=OWNER`
are accepted. The reviewer posts an updated `ai-review-receipt:v1` bound to the same head
SHA with the dismissed findings struck through and audit metadata recorded. Local CLI also
supports `--dismiss "<reason>" [--file <path>]`.

No API key belongs in TOML, repository variables, comments, or receipts. Keep provider
credentials in Worker secrets or the local machine's secret store.

The local CLI also requires `REVIEWER_LOGIN`; it refuses to spend API credits when it
cannot bind existing receipts to its own authenticated App identity. It accepts
`AI_REVIEW_PROVIDER=opencode` with the same environment variables.

## Verification

```sh
npm test
```


