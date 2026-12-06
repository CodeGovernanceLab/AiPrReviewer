import test from 'node:test';
import assert from 'node:assert/strict';

import {
  classifyProviderFailureReason,
  isNonRetryableProviderError,
  isQuotaExhaustedError,
} from '../packages/review-core/provider.mjs';
import { formatPrimaryUnavailableComment } from '../packages/review-core/receipt.mjs';
import {
  hasPrimaryUnavailableForHead,
  parsePrimaryUnavailableStatus,
  planPullRequestWebhook,
} from '../packages/review-core/policy.mjs';
import {
  planApiReviewer,
  primaryCircuitCooldownMinutesFromEnv,
} from '../packages/review-core/route.mjs';

const HEAD_SHA = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const OTHER_SHA = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

test('classifyProviderFailureReason identifies quota 402/429 and non-retryable statuses', () => {
  const err402 = Object.assign(new Error('LLM API failed with HTTP 402'), { status: 402 });
  assert.equal(isNonRetryableProviderError(err402), true);
  assert.equal(isQuotaExhaustedError(err402), true);
  assert.equal(classifyProviderFailureReason(err402), 'quota_exhausted');

  const err429 = Object.assign(new Error('HTTP 429 monthly allowance exceeded'), { status: 429 });
  assert.equal(isQuotaExhaustedError(err429), true);
  assert.equal(classifyProviderFailureReason(err429), 'quota_exhausted');

  const err401 = Object.assign(new Error('Unauthorized'), { status: 401 });
  assert.equal(isQuotaExhaustedError(err401), false);
  assert.equal(classifyProviderFailureReason(err401), 'auth_failed');
});

test('primary unavailable status comment round-trips and enforces trusted reviewer identity', () => {
  const body = formatPrimaryUnavailableComment({
    headSha: HEAD_SHA,
    provider: 'opencode',
    reason: 'quota_exhausted',
  });
  assert.match(body, /`primary=opencode\(quota_exhausted\) -> fallback=ready`/);
  const parsed = parsePrimaryUnavailableStatus(body);
  assert.deepEqual(parsed, {
    status: 'primary_unavailable',
    provider: 'opencode',
    commitSha: HEAD_SHA,
    reason: 'quota_exhausted',
  });

  const trusted = { 'pigbibi-opencode-reviewer[bot]': ['opencode'] };
  assert.equal(
    hasPrimaryUnavailableForHead(
      [{ user: { login: 'pigbibi-opencode-reviewer[bot]' }, body }],
      HEAD_SHA,
      { reviewerProviders: trusted }
    ),
    true
  );
  // Untrusted author or mismatched head SHA must not trigger fast failover.
  assert.equal(
    hasPrimaryUnavailableForHead(
      [{ user: { login: 'random-user' }, body }],
      HEAD_SHA,
      { reviewerProviders: trusted }
    ),
    false
  );
  assert.equal(
    hasPrimaryUnavailableForHead(
      [{ user: { login: 'pigbibi-opencode-reviewer[bot]' }, body }],
      OTHER_SHA,
      { reviewerProviders: trusted }
    ),
    false
  );
});

test('planPullRequestWebhook dispatches immediately on primary_unavailable status comment', () => {
  const body = formatPrimaryUnavailableComment({
    headSha: HEAD_SHA,
    provider: 'opencode',
    reason: 'quota_exhausted',
  });
  const plan = planPullRequestWebhook({
    eventName: 'issue_comment',
    payload: {
      action: 'created',
      installation: { id: 42 },
      repository: { owner: { login: 'Pigbibi' }, name: 'MedicalClaimAssistant' },
      issue: { number: 182, pull_request: {} },
      comment: { id: 99, body, user: { login: 'pigbibi-opencode-reviewer[bot]' } },
    },
    mentionHandle: '@pigbibi-ai-reviewer review',
  });
  assert.equal(plan.action, 'fetch_and_dispatch');
  assert.equal(plan.immediate, true);
  assert.equal(plan.forceProvider, false);
  assert.equal(plan.prNumber, 182);
});

test('planApiReviewer runs fallback immediately when primaryUnavailable is true', () => {
  const decision = planApiReviewer({
    provider: 'deepseek',
    role: 'fallback',
    existingProviders: [],
    requiredProviders: 1,
    graceMinutes: 10,
    waitedForFallback: false,
    primaryUnavailable: true,
  });
  assert.equal(decision.run, true);
  assert.equal(decision.waitMinutes, 0);
  assert.equal(decision.reason, 'fallback_after_primary_unavailable');

  const stickyDecision = planApiReviewer({
    provider: 'deepseek',
    role: 'fallback',
    existingProviders: [],
    requiredProviders: 1,
    graceMinutes: 10,
    waitedForFallback: false,
    stickyProvider: 'opencode',
    primaryUnavailable: true,
  });
  assert.equal(stickyDecision.run, true);
  assert.equal(stickyDecision.waitMinutes, 0);
  assert.equal(stickyDecision.reason, 'fallback_after_primary_unavailable');

  assert.equal(primaryCircuitCooldownMinutesFromEnv({}), 360);
  assert.equal(primaryCircuitCooldownMinutesFromEnv({ PRIMARY_CIRCUIT_COOLDOWN_MINUTES: '120' }), 120);
});
