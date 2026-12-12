import test from 'node:test';
import assert from 'node:assert/strict';
import {buildReviewMessages, runDeepSeekReview} from '../packages/review-core/provider.mjs';

const paths = ['src/one.js', 'src/two.js'];
const base = {
  pr: {number: 1, title: 'sample'}, allFiles: paths, diffText: '+changed_line();',
  fileStatusList: paths.map(filename => ({filename, status: 'modified'})),
  batchIndex: 0, totalBatches: 2,
};
test('a complete status manifest replaces duplicate path lists, not the diff', () => {
  const {user} = buildReviewMessages(base);
  assert.equal(user.split(paths[1]).length, 2);
  assert.match(user, /Review Batch 1\/2/);
  assert.match(user, /Trusted PR File Manifest/);
  assert.match(user, /\+changed_line/);
  for (const files of [[], base.fileStatusList.slice(0, 1), [...base.fileStatusList, {filename:'skipped.lock'}]]) {
    assert.ok(buildReviewMessages({...base, fileStatusList: files}).user.includes(paths.join(', ')));
  }
});
test('do not repeat an identical incremental patch or omit a distinct patch', () => {
  const previousReview = {headSha:'a'.repeat(40), findings:[]};
  const messages = incrementalDiffText => buildReviewMessages({...base, previousReview, incrementalDiffText}).user;
  const same = messages(base.diffText);
  assert.equal(same.split(base.diffText).length, 2);
  assert.match(same, /Incremental Diff since/);
  assert.ok(messages('+other_change();').includes('+other_change();'));
});

test('the output example parses as JSON and blank or truncated responses never pass', async () => {
  const messages = buildReviewMessages(base);
  const example = messages.system.match(/JSON example: (\{.*\})/);
  assert.ok(example);
  assert.ok(Array.isArray(JSON.parse(example[1]).findings));
  for (const content of ['', '    ', '{"summary":"private example"', null]) {
    const fetch = async () => Response.json({ choices: [{finish_reason: 'stop', message: {content}}] });
    await assert.rejects(runDeepSeekReview({apiKey:'fixture', messages}, fetch), error =>
      /empty model review|invalid review json/i.test(error.message) && !error.message.includes('private example'));
  }
});
