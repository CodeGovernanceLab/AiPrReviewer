import test from 'node:test';
import assert from 'node:assert/strict';
import { formatReceiptComment } from '../packages/review-core/receipt.mjs';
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
    existingReviewers: policy.collectBatchReviewers(comments, sha, { reviewerProviders }),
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

test('old, forged, incomplete or superseded receipts cannot suppress a full review', () => {
  const own = reviewed('two[bot]');
  for (const data of [
    { batch_count: undefined, batches: undefined }, { commit_sha: 'a'.repeat(40) },
    { provider: 'untrusted' }, { coverage: 'partial' }, { batch_count: 2 },
    { batches: [{ model: 'other', coverage: 'complete', fallback: true, unresolved_findings: false }] },
  ]) assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', data)])).run, true);
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', {}, 1, 'User')])).run, true);
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', { coverage: 'partial' }, 2), own])).run, true);
  assert.equal(planApiReviewer(dispatch([reviewed('two[bot]', { commit_sha: 'a'.repeat(40) }, 2), own])).run, false);
});

test('a fallback rechecks login-bound receipts after the grace period', async () => {
  const result = await decideLocalReview({
    ...dispatch([]), role: 'fallback', graceMinutes: 1, headSha: sha,
    wait: async () => {},
    refreshProviders: async () => ({ providers: ['example'], reviewers: ['one[bot]', 'two[bot]'], headSha: sha }),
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
