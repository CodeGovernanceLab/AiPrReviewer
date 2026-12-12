import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createResilientReviewer,
  resolveProviderOrder,
  createHealthStore,
  activeSubscriptionProviders,
  markSubscriptionActive,
  markSubscriptionDormant,
  classifySubscriptionWebhookSender,
  isSubscriptionQuotaOrErrorComment,
  hasSubscriptionStartSignal,
  probeDeepSeekBalance,
  buildDeterministicNonCodeResult,
  healthKvKey,
  computeApiCooldownUntilMs,
} from '../packages/review-core/index.mjs';
import { planPullRequestWebhook } from '../packages/review-core/policy.mjs';

function makeFakeKv() {
  const backing = new Map();
  return {
    backing,
    async get(key, type) {
      const raw = backing.get(key);
      if (raw === undefined) return null;
      return type === 'json' ? JSON.parse(raw) : raw;
    },
    async put(key, value) {
      backing.set(key, String(value));
    },
  };
}

test('createResilientReviewer fails over opencode -> deepseek -> gemini in 0ms and persists KV health', async () => {
  const kv = makeFakeKv();
  let clock = Date.UTC(2026, 11, 7, 10, 0, 0);
  const env = {
    AI_REVIEW_PROVIDER: 'deepseek',
    OPENCODE_API_KEY: 'oc-key',
    OPENCODE_MODEL: 'glm-5.3',
    DEEPSEEK_API_KEY: 'ds-key',
    DEEPSEEK_MODEL: 'deepseek-flash',
    GEMINI_API_KEY: 'gm-key',
    GEMINI_MODEL: 'gemini-3.8-flash',
    REVIEW_HEALTH_KV: kv,
  };
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    const parsed = new URL(url);
    if (parsed.hostname.endsWith('opencode.ai')) {
      return new Response('quota exceeded', { status: 429 });
    }
    if (parsed.hostname === 'api.deepseek.com' && parsed.pathname === '/chat/completions') {
      return new Response('Insufficient Balance', { status: 402 });
    }
    if (parsed.hostname === 'generativelanguage.googleapis.com') {
      return new Response(JSON.stringify({
        candidates: [{ content: { parts: [{ text: '{"summary":"Gemini clean","unresolved_findings":false,"findings":[]}' }] } }],
      }), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const reviewer = createResilientReviewer({ env, fetchImpl, now: () => clock });
  assert.deepEqual(reviewer.configuredProviders(), ['opencode', 'deepseek', 'gemini']);

  // First PR: tries opencode (429) -> deepseek (402) -> gemini (200) in one call.
  const first = await reviewer.review({
    messages: { system: 'Review', user: 'diff' },
    repo: 'Org/Repo',
    prNumber: 1,
    headSha: 'a'.repeat(40),
  });
  assert.equal(first.fallback, true);
  assert.equal(first.provider, 'deepseek');
  assert.equal(first.actualProvider, 'gemini');
  assert.equal(first.model, 'gemini:gemini-3.8-flash');
  assert.equal(first.verdict.unresolved_findings, false);
  assert.equal(calls.length, 3);
  assert.equal(first.attempts.map(a => `${a.provider}:${a.status}`).join(','), 'opencode:failed,deepseek:failed,gemini:ok');

  // Second PR 1 minute later: reads KV health map -> skips opencode & deepseek with 0 HTTP calls to them!
  calls.length = 0;
  clock += 60_000;
  const second = await reviewer.review({
    messages: { system: 'Review', user: 'diff' },
    repo: 'Org/Repo',
    prNumber: 2,
    headSha: 'b'.repeat(40),
  });
  assert.equal(second.fallback, true);
  assert.equal(second.actualProvider, 'gemini');
  assert.equal(calls.length, 1);
  assert.equal(new URL(calls[0]).hostname, 'generativelanguage.googleapis.com');
  assert.equal(second.attempts[0].status, 'skipped_down');
  assert.equal(second.attempts[1].status, 'skipped_down');
  assert.equal(second.attempts[2].status, 'ok');
});

test('refreshHealth probes free DeepSeek /user/balance and expires stale OpenCode cooldowns', async () => {
  const kv = makeFakeKv();
  let clock = Date.UTC(2026, 11, 7, 10, 0, 0);
  const env = {
    DEEPSEEK_API_KEY: 'ds-key',
    OPENCODE_API_KEY: 'oc-key',
    OPENCODE_MODEL: 'glm-5.3',
    REVIEW_HEALTH_KV: kv,
  };

  // Seed opencode down until UTC midnight + 5m, deepseek down.
  await kv.put('review_health:v1', JSON.stringify({
    opencode: { state: 'down', reason: 'quota_exhausted', untilMs: Date.UTC(2026, 11, 8, 0, 5, 0) },
    deepseek: { state: 'down', reason: 'quota_exhausted', untilMs: clock + 6 * 3600_000 },
  }));

  // DeepSeek balance still 0 before midnight -> stays down, opencode not yet expired.
  let balanceAvailable = false;
  const fetchImpl = async (url) => {
    assert.equal(url, 'https://api.deepseek.com/user/balance');
    return new Response(JSON.stringify({
      is_available: balanceAvailable,
      balance_infos: [{ currency: 'CNY', total_balance: balanceAvailable ? '20.00' : '0.00' }],
    }), { status: 200 });
  };
  const reviewer = createResilientReviewer({ env, fetchImpl, now: () => clock });
  const r1 = await reviewer.refreshHealth();
  assert.equal(r1.deepseekProbe.checked, true);
  assert.equal(r1.deepseekProbe.available, false);
  assert.equal(r1.health.deepseek.state, 'down');
  assert.deepEqual(r1.expired, []);

  // Next day after UTC 00:05 and user topped up DeepSeek -> deepseek becomes up, opencode expires to half_open.
  clock = Date.UTC(2026, 11, 8, 0, 10, 0);
  balanceAvailable = true;
  const r2 = await reviewer.refreshHealth();
  assert.equal(r2.health.deepseek.state, 'up');
  assert.equal(r2.health.deepseek.totalBalance, '20.00');
  assert.deepEqual(r2.expired, ['opencode', 'deepseek']);
  assert.equal(r2.health.opencode.state, 'half_open');

  // Custom proxy base URL and plaintext HTTP are skipped safely.
  const skipped = await probeDeepSeekBalance({ apiKey: 'k', baseUrl: 'https://proxy.example.com/v1/chat/completions' });
  assert.deepEqual(skipped, { checked: false, reason: 'custom_base_url_skipped' });
  const insecure = await probeDeepSeekBalance({ apiKey: 'k', baseUrl: 'http://api.deepseek.com/chat/completions' });
  assert.deepEqual(insecure, { checked: false, reason: 'custom_base_url_skipped' });
});

test('resolveProviderOrder strictly honors explicit REVIEW_PROVIDER_ORDER without silently appending excluded providers', () => {
  assert.deepEqual(resolveProviderOrder({}), ['opencode', 'deepseek', 'gemini']);
  assert.deepEqual(resolveProviderOrder({ REVIEW_PROVIDER_ORDER: 'gemini,deepseek' }), ['gemini', 'deepseek']);
  assert.deepEqual(resolveProviderOrder({ REVIEW_PROVIDER_ORDER: 'gemini' }), ['gemini']);
});

test('buildDeterministicNonCodeResult produces clean non-code receipt for lockfile-only PRs', () => {
  const res = buildDeterministicNonCodeResult({
    provider: 'deepseek',
    skippedFiles: [{ filename: 'package-lock.json', status: 'modified', additions: 6, deletions: 6 }],
  });
  assert.equal(res.provider, 'deepseek');
  assert.equal(res.model, 'deterministic-non-code-check');
  assert.equal(res.verdict.unresolved_findings, false);
  assert.match(res.verdict.summary, /1 skipped lockfile/);
});

test('passive subscription auto-wake starts dormant (0s wait), wakes on bot review, and sleeps on silence or quota error', async () => {
  const kv = makeFakeKv();
  const store = createHealthStore({ REVIEW_HEALTH_KV: kv });

  // Initially dormant -> zero active subscriptions -> 0s wait.
  assert.deepEqual(activeSubscriptionProviders(await store.read()), []);

  // Webhook from claude[bot] wakes claude to active.
  assert.equal(classifySubscriptionWebhookSender('claude[bot]'), 'claude');
  assert.equal(classifySubscriptionWebhookSender('chatgpt-codex-connector[bot]'), 'codex');
  await markSubscriptionActive(store, 'claude', 1000);
  assert.deepEqual(activeSubscriptionProviders(await store.read()), ['claude']);
  assert.deepEqual(activeSubscriptionProviders(await store.read(), ['codex']), []);

  const head = 'e'.repeat(40);
  // No comment & no check run -> started: false -> caller demotes back to dormant.
  const silent = hasSubscriptionStartSignal({ comments: [], checkRuns: [], headSha: head, providers: ['claude'] });
  assert.equal(silent.started, false);
  assert.equal(silent.completed, false);

  // In-progress check run from claude -> started: true.
  const running = hasSubscriptionStartSignal({
    comments: [],
    checkRuns: [{ name: 'Claude Code Review', status: 'in_progress', conclusion: null }],
    headSha: head,
    providers: ['claude'],
  });
  assert.equal(running.started, true);
  assert.equal(running.completed, false);

  // Normal review prose mentioning "insufficient error handling" or "rate limit" must NOT trigger false quota error.
  const normalReview = '### AI Code Review\n#### Findings\n- **[MEDIUM]** `api.js`: insufficient error handling on rate limit responses.';
  assert.equal(isSubscriptionQuotaOrErrorComment(normalReview, 'claude[bot]'), false);

  // Stale quota comment from an earlier commit (before sinceMs and not mentioning current head) must be ignored.
  const quotaBody = 'Claude usage limit reached for this billing period.';
  assert.equal(isSubscriptionQuotaOrErrorComment(quotaBody, 'claude[bot]'), true);
  const staleIgnored = hasSubscriptionStartSignal({
    comments: [{ user: { login: 'claude[bot]' }, body: quotaBody, created_at: '2026-12-01T00:00:00Z' }],
    checkRuns: [],
    headSha: head,
    providers: ['claude'],
    sinceMs: Date.parse('2026-12-07T00:00:00Z'),
  });
  assert.equal(staleIgnored.quotaError, false);

  // Recent quota error comment after sinceMs -> quotaError: true AND planPullRequestWebhook dispatches immediately.
  const quotaSignal = hasSubscriptionStartSignal({
    comments: [{ user: { login: 'claude[bot]' }, body: quotaBody, created_at: '2026-12-07T00:01:00Z' }],
    checkRuns: [],
    headSha: head,
    providers: ['claude'],
    sinceMs: Date.parse('2026-12-07T00:00:00Z'),
  });
  assert.equal(quotaSignal.quotaError, true);

  const plan = planPullRequestWebhook({
    eventName: 'issue_comment',
    payload: {
      action: 'created',
      installation: { id: 1 },
      repository: { owner: { login: 'Org' }, name: 'App' },
      issue: { number: 7, pull_request: {} },
      comment: { id: 99, user: { login: 'claude[bot]' }, body: quotaBody },
    },
    mentionHandle: '@cgl-ai-reviewer review',
  });
  assert.equal(plan.action, 'fetch_and_dispatch');

  // Demote to dormant -> back to 0s wait.
  await markSubscriptionDormant(store, 'claude', 'quota_exhausted', 2000);
  assert.deepEqual(activeSubscriptionProviders(await store.read()), []);
});

test('the resilient chain records why each provider was not used', async () => {
  const kv = makeFakeKv();
  const clock = Date.UTC(2026, 11, 11, 9, 0, 0);
  const env = {
    AI_REVIEW_PROVIDER: 'opencode',
    OPENCODE_API_KEY: 'oc-key',
    OPENCODE_MODEL: 'glm-5.3',
    DEEPSEEK_API_KEY: 'ds-key',
    REVIEW_HEALTH_KV: kv,
    REVIEW_PROVIDER_ORDER: 'opencode,deepseek',
  };
  const store = createHealthStore(env);
  await store.write({ deepseek: { state: 'down', reason: 'provider_unavailable', untilMs: clock + 60_000 } });
  const fetchImpl = async () => new Response('quota exceeded', { status: 429 });
  const reviewer = createResilientReviewer({ env, fetchImpl, now: () => clock });
  await assert.rejects(reviewer.review({ messages: { system: 'Review', user: 'diff' } }), err => {
    assert.deepEqual(err.attempts, [
      { provider: 'opencode', status: 'failed', reason: 'quota_exhausted', httpStatus: 429 },
      { provider: 'deepseek', status: 'skipped_down', reason: 'provider_unavailable', untilMs: clock + 60_000 },
    ]);
    return true;
  });
});

test('reviewers sharing one KV namespace keep separate health maps', async () => {
  const kv = makeFakeKv();
  const cgl = createHealthStore({ REVIEW_HEALTH_KV: kv, REVIEWER_LOGIN: 'cgl-ai-reviewer[bot]' });
  const qsl = createHealthStore({ REVIEW_HEALTH_KV: kv, REVIEWER_LOGIN: 'qsl-ai-reviewer[bot]' });
  await qsl.write({ deepseek: { state: 'down', reason: 'quota_exhausted', untilMs: 1 } });
  assert.deepEqual(await cgl.read(), {});
  assert.equal((await qsl.read()).deepseek.state, 'down');
  assert.equal(healthKvKey({ REVIEWER_LOGIN: 'CGL-AI-Reviewer[bot]' }), 'review_health:v1:cgl-ai-reviewer[bot]');
  assert.equal(healthKvKey({}), 'review_health:v1');
});

test('a transient provider failure cools down for minutes, quota and auth for hours', () => {
  const now = Date.UTC(2026, 11, 11, 8, 45, 0);
  for (const provider of ['opencode', 'deepseek', 'gemini']) {
    assert.equal(computeApiCooldownUntilMs(provider, 'provider_unavailable', now), now + 10 * 60_000);
  }
  assert.equal(computeApiCooldownUntilMs('opencode', 'quota_exhausted', now), Date.UTC(2026, 11, 12, 0, 5, 0));
  assert.equal(computeApiCooldownUntilMs('deepseek', 'quota_exhausted', now), now + 6 * 3600_000);
  assert.equal(computeApiCooldownUntilMs('deepseek', 'auth_failed', now), now + 6 * 3600_000);
});

