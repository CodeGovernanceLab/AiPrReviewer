import test from 'node:test';
import assert from 'node:assert/strict';
import { findLatestReceiptForHead, isLowRiskAutomatedPr, shouldSkipLowRiskBotPr } from '../packages/review-core/policy.mjs';
import { INDEPENDENT_REVIEW_COUNT } from '../packages/review-core/route.mjs';
import { requiredProviderCountForReview, reviewScope } from '../packages/review-core/provider.mjs';

test('public receipts stay scoped to the requested bot even when both hide their models', () => {
  const sha = 'a'.repeat(40);
  const comments = ['first[bot]', 'second[bot]'].map((login, i) => {
    const review = {commit_sha: sha, provider: 'central', model: 'withheld', status: 'completed',
      coverage: 'complete', unresolved_findings: i === 1};
    return {id: i + 1, user: {type: 'Bot', login}, body: '<!-- ai-review-receipt:v1 ' + JSON.stringify({review}) + ' -->'};
  });
  const read = reviewerLogin => findLatestReceiptForHead(comments, sha, {reviewerLogin, provider:'example'});
  assert.equal(read('first[bot]').commentId, 1);
  assert.equal(read('first[bot]').unresolvedFindings, false);
  assert.equal(read('second[bot]').commentId, 2);
  assert.equal(read('second[bot]').unresolvedFindings, true);
  assert.equal(read('other[bot]'), null);
});

test('a single-model route does not authorize a lower evidence tier', () => {
  const files = [{filename:'package.json', status:'modified'}];
  const pr = {user:{login:'dependabot[bot]'}, title:'Bump sample from 1.0.0 to 1.0.1'};
  const models = requiredProviderCountForReview({allFiles:['package.json']});
  assert.equal(models, 1);
  assert.equal(isLowRiskAutomatedPr({pr, files, requiredProviders:models}), true);
  assert.equal(isLowRiskAutomatedPr({pr, files, requiredProviders:INDEPENDENT_REVIEW_COUNT}), false);
  assert.equal(shouldSkipLowRiskBotPr({pr, files, requiredProviders:INDEPENDENT_REVIEW_COUNT}), false);
});

test('compact dependency prompts never imply an exemption or partial coverage', () => {
  const pr = {user:{login:'dependabot[bot]'}, title:'Bump sample from 1.0.0 to 1.0.1'};
  const files = [{filename:'package.json', status:'modified'}];
  assert.deepEqual(reviewScope({pr, files}, INDEPENDENT_REVIEW_COUNT),
    {lightweight:true, canReuse:false, canSkip:false});
  for (const filename of ['.github/workflows/build.yml', 'src/auth.js', 'lib.js']) {
    assert.deepEqual(reviewScope({pr, files:[...files, {filename, status:'modified'}]}, INDEPENDENT_REVIEW_COUNT),
      {lightweight:false, canReuse:false, canSkip:false});
  }
  assert.equal(reviewScope({pr, files:[{...files[0], previous_filename:'auth.js'}]}, 1).canReuse, false);
  assert.equal(reviewScope({pr, files}, 1).canReuse, true);
});
