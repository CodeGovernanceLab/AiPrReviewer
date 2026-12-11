# AiPrReviewer

Zero-VPS, universal AI PR reviewer built with a platform-agnostic `review-core` and interchangeable adapters:

- **Cloudflare Workflows (`adapters/cloudflare-workflow/`)**: OpenCode primary deployments with DeepSeek fallback across 2 Cloudflare accounts, with zero per-repo workflow files.
- **Mac mini / Local CLI (`adapters/local-cli/`)**: private repository reviewer using the same trusted-receipt and provider-quorum rules as the Worker.

## Review route

Codex and Claude subscription reviewers are opt-in only. Set `CODEX_REVIEW_ENABLED=true`
or `CLAUDE_REVIEW_ENABLED=true` to enable one; unset or `false` keeps it off. `auto` is
not a valid value and fails closed.

The API review chain is explicit: `opencode` is the primary reviewer and `deepseek` is
the fallback. A primary-role deployment runs immediately. A fallback-role deployment
waits `FALLBACK_GRACE_MINUTES` (default `10`), then runs only when no trusted receipt for
this exact head exists from another provider. When `requiredProviders=2` (security-sensitive
paths), a fallback-role deployment runs immediately because both independent receipts are
required. The legacy `secondary` role has no grace window: it runs only when two
providers are required and one is still missing.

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
wrangler secret put GEMINI_API_KEY -c wrangler.<org>.toml
```

Each organization runs a single unified Worker (`qsl`, `gdei`, `pigbibi`, `cgl`)
that fails over across OpenCode, DeepSeek, and Gemini in-process using
`REVIEW_HEALTH_KV` cooldown tracking. The legacy standalone `*-opencode-pr-reviewer`
Workers have been retired.

### When every provider fails

The chain tries providers in `REVIEW_PROVIDER_ORDER` order (default opencode, deepseek,
gemini) and skips any provider without credentials. A quota, auth, rate-limit or 5xx
failure marks that provider down in `REVIEW_HEALTH_KV` and moves to the next one. A
provider already marked down is skipped until its cooldown ends. A transient failure
(timeout, 5xx, network: `provider_unavailable`) cools down for 10 minutes. Quota and auth
failures cool down longer: OpenCode until 00:05 UTC the next day (at least one hour),
DeepSeek six hours, Gemini six hours for quota (30 minutes for auth). The 15-minute cron checks the DeepSeek balance and
marks DeepSeek up again whenever the balance is available.

Each reviewer keeps its own health map under `review_health:v1:<REVIEWER_LOGIN>`, so
Workers that share one KV namespace but hold different provider keys do not mark a
provider down for each other.

If no provider can review, the reviewer posts one `fallback_unavailable` comment per
head. The first line names the Worker's configured provider. The list below it names
every provider tried and why it was not used, for example:

```text
- opencode: quota_exhausted (HTTP 429)
- deepseek: skipped, marked down until 2026-12-11T15:03Z after provider_unavailable
```

Fix the providers on that list. A provider marked down needs no action once its cause is
gone; it is retried after its cooldown. Push a new commit or mention `@<reviewer> review`
to review the head again. Worker logs in Cloudflare show the provider's own error text.

An explicit `@<reviewer> review` mention forces that App's provider to review the exact
head even when another provider has already completed. It never duplicates its own
existing receipt.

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


