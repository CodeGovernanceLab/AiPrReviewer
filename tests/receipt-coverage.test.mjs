import test from 'node:test';
import assert from 'node:assert/strict';
import { formatReceiptComment, formatFallbackUnavailableComment, formatPrimaryUnavailableComment } from '../packages/review-core/receipt.mjs';
import { mergeBatchVerdicts, parseVerdict, runDeepSeekReview, runGeminiReview } from '../packages/review-core/provider.mjs';
import * as policy from '../packages/review-core/policy.mjs';
import { planApiReviewer } from '../packages/review-core/route.mjs';
import { decideLocalReview } from '../adapters/local-cli/review-pr.mjs';

const verdict = { summary: 'Clean', findings: [], unresolved_findings: false };
const first = { provider: 'example', model: 'one+two', verdict, fallback: false };
const second = { provider: 'example', model: 'other', verdict: { ...verdict, unresolved_findings: true }, fallback: true };

function receipt(extra) {
  const body = formatReceiptComment({ headSha: 'c'.repeat(40), ...first, ...extra });
  return JSON.parse(body.match(/<!-- ai-review-receipt:v1 (.+) -->/)[1]).review;
}

test('each batch is one verdict even with multiple models, preserving a non-final fallback and blocker', () => {
  const batchResults = [second, first];
  const review = receipt({ ...mergeBatchVerdicts(batchResults), batchResults, batchCount: 2 });
  assert.equal(review.batch_count, 2);
  assert.deepEqual(review.batches, [
    { model: 'other', coverage: 'complete', fallback: true, unresolved_findings: true },
    { model: 'one+two', coverage: 'complete', fallback: false, unresolved_findings: false },
  ]);
  assert.equal(review.unresolved_findings, true);
});

test('never invents batch evidence or certifies partial coverage', () => {
  assert.equal(receipt({}).batches, undefined);
  assert.equal(receipt({ batchResults: [], batchCount: 0 }).batches, undefined);
  const partial = receipt({ batchResults: [first], batchCount: 1, truncated: true });
  assert.equal(partial.coverage, 'partial');
  assert.equal(partial.batches[0].coverage, 'partial');
  assert.throws(() => receipt({ batchResults: [first], batchCount: 2 }), /batch/i);
});

test('a missing verdict or a contradictory blocking finding cannot pass as clean', () => {
  for (const response of [{}, { findings: [] }, { unresolved_findings: false }]) {
    assert.throws(() => parseVerdict(JSON.stringify(response)), /findings/);
  }
  const result = parseVerdict(JSON.stringify({ ...verdict, findings: [{ severity: 'high', message: 'broken' }] }));
  assert.equal(result.unresolved_findings, true);
});

test('a provider cutoff cannot produce a complete review even with parseable JSON', async () => {
  const text = JSON.stringify(verdict);
  const input = { apiKey: 'example', messages: { system: 'test', user: 'test' }, model: 'example' };
  await assert.rejects(runDeepSeekReview(input, async () => Response.json({
    choices: [{ finish_reason: 'length', message: { content: text } }],
  })), /incomplete/i);
  await assert.rejects(runGeminiReview(input, async () => Response.json({
    candidates: [{ finishReason: 'MAX_TOKENS', content: { parts: [{ text }] } }],
  })), /incomplete/i);
});

const sha = 'c'.repeat(40);
const reviewerProviders = { 'one[bot]': ['example'], 'two[bot]': ['example'] };
function reviewed(login, data, id = 1, type = 'Bot') {
  const review = receipt({ batchResults: [first], batchCount: 1 });
  return { id, user: { login, type }, body: `<!-- ai-review-receipt:v1 ${JSON.stringify({ review: { ...review, ...data } })} -->` };
}
function dispatch(comments, reviewerLogin = 'two[bot]') {
  return {
    provider: 'example',
    reviewerLogin,
    existingProviders: ['example'],
    ...policy.collectBatchReviewers(comments, sha, { reviewerProviders }),
  };
}

test('two independent bots using one provider review a regular PR once each', () => {
  const one = reviewed('one[bot]');
  const two = reviewed('two[bot]');
  assert.equal(planApiReviewer(dispatch([one])).run, true);
  assert.equal(planApiReviewer(dispatch([one, two], 'TWO[BOT]')).reason, 'own_receipt');
  assert.equal(planApiReviewer(dispatch([one, two], 'third[bot]')).reason, 'quorum_satisfied');
  assert.equal(planApiReviewer(dispatch([one, one], 'third[bot]')).run, true);
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', { unresolved_findings: true })])).reason, 'own_receipt');
});

test('forged and stale receipts cannot suppress dispatch; incomplete results cannot count', () => {
  const own = reviewed('two[bot]');
  for (const data of [
    { batch_count: undefined, batches: undefined }, { commit_sha: 'a'.repeat(40) },
    { provider: 'untrusted' }, { coverage: 'partial' }, { skipped_assets: ['example.svg'] }, { batch_count: 2 },
    { batches: [{ model: 'other', coverage: 'complete', fallback: true, unresolved_findings: false }] },
  ]) {
    const plan = dispatch([reviewed('two[bot]', data)]);
    assert.deepEqual(plan.existingReviewers, []);
    assert.equal(planApiReviewer(plan).run, Boolean(data.commit_sha || data.provider));
  }
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', {}, 1, 'User')])).run, true);
  assert.deepEqual(dispatch([reviewed('two[bot]', { coverage: 'partial' }, 2), own]).existingReviewers, []);
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', { commit_sha: 'a'.repeat(40) }, 2), own])).run, false);
});

test('a fallback rechecks login-bound receipts after the grace period', async () => {
  const result = await decideLocalReview({
    ...dispatch([]), role: 'fallback', graceMinutes: 1, headSha: sha,
    wait: async () => {},
    refreshProviders: async () => ({ providers: ['example'], existingReviewers: ['one[bot]', 'two[bot]'], headSha: sha }),
  });
  assert.equal(result.decision.reason, 'own_receipt');
});

test('a posted bot receipt quoting a mention cannot dispatch another review', () => {
  const comment = reviewed('one[bot]', { coverage: 'partial' });
  comment.body += '\nExample request: @ai-reviewer review';
  const payload = {
    action: 'created', installation: { id: 1 },
    repository: { owner: { login: 'example' }, name: 'demo' },
    issue: { number: 1, pull_request: {} }, comment,
  };
  assert.equal(policy.planPullRequestWebhook({ eventName: 'issue_comment', payload }).action, 'ignore');
});

test('a forced retry cannot re-bill partial work or turn it into another vote', async () => {
  for (const data of [{ coverage: 'partial' }, { batches: [{ ...first, fallback: true, coverage: 'complete', unresolved_findings: false }] }]) {
    const comments = [reviewed('two[bot]', data)];
    const plan = { ...dispatch(comments), forceProvider: true };
    assert.equal(planApiReviewer(plan).run, false);
    assert.equal((await decideLocalReview(plan)).decision.run, false);
    assert.equal(planApiReviewer(dispatch([...comments, reviewed('one[bot]')], 'third[bot]')).run, true);
  }
  assert.equal(planApiReviewer({ ...dispatch([reviewed('two[bot]', { commit_sha: 'd'.repeat(40) })]), forceProvider: true }).run, true);
});

test('public status and receipt markers retain evidence without provider diagnostics', () => {
  const result = { provider: 'example', model: 'one+two', verdict, fallback: true };
  const input = { headSha: sha, publicRepo: true, ...result, batchResults: [result], batchCount: 1 };
  const body = formatReceiptComment(input);
  const user = { login: 'one[bot]', type: 'Bot' };
  const comments = [{ user, body }];
  assert.doesNotMatch(body, /example|one\+two/);
  assert.match(body, /"fallback":true/);
  assert.deepEqual(dispatch(comments).existingReviewers, []);
  assert.deepEqual(dispatch(comments).attemptedReviewers, ['one[bot]']);
  assert.deepEqual(dispatch([{ user: { ...user, login: 'other[bot]' }, body }]).attemptedReviewers, []);
  const status = { ...input, reason: 'quota_exhausted', attempts: [{ provider: 'example', httpStatus: 429, status: 'failed' }] };
  const primary = formatPrimaryUnavailableComment(status);
  const unavailable = formatFallbackUnavailableComment(status);
  for (const message of [primary, unavailable]) assert.doesNotMatch(message, /example|quota|429|one\+two/);
  assert.ok(policy.hasPrimaryUnavailableForHead([{ user, body: primary }], sha, { reviewerProviders }));
  assert.ok(policy.hasFallbackUnavailableForHead([{ user, body: unavailable }], sha, { reviewerProviders }));
});

test('partial work observed during the fallback wait stops a repeat charge', async () => {
  const partial = reviewed('two[bot]', { coverage: 'partial' });
  const plan = await decideLocalReview({
    ...dispatch([]), role: 'fallback', graceMinutes: 1, headSha: sha,
    wait: async () => {},
    refreshProviders: async () => ({ ...dispatch([partial]), headSha: sha }),
  });
  assert.equal(plan.decision.reason, 'own_receipt');
});
