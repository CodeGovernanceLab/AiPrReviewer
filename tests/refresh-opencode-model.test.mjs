import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isNewerGlmModel,
  isNewerKimiModel,
  selectLatestOpenCodeGlmModel,
  selectLatestOpenCodeKimiModel,
  updateWranglerCrossReviewModel,
  updateWranglerOpenCodeModel,
} from '../scripts/refresh-opencode-model.mjs';

test('selectLatestOpenCodeGlmModel picks highest bare flagship GLM and ignores flash/deepseek', () => {
  const latest = selectLatestOpenCodeGlmModel([
    'opencode-go/deepseek-v4',
    'opencode-go/glm-5.2',
    'opencode-go/glm-5.3-flash',
    'opencode-go/glm-5.3',
    'opencode-go/glm-5.4',
    'glm-5.1',
  ]);
  assert.equal(latest, 'glm-5.3');
  assert.equal(
    selectLatestOpenCodeGlmModel(['opencode-go/glm-5.3', 'opencode-go/glm-5.4'], { deferredModels: [] }),
    'glm-5.4'
  );
});

test('isNewerGlmModel only allows strictly newer versions and refuses downgrades', () => {
  assert.equal(isNewerGlmModel('glm-5.4', 'glm-5.3'), true);
  assert.equal(isNewerGlmModel('glm-5.3', 'glm-5.3'), false);
  assert.equal(isNewerGlmModel('glm-5.2', 'glm-5.3'), false);
  assert.equal(isNewerGlmModel('glm-5.3', 'replace-with-opencode-model'), true);
});

test('updateWranglerOpenCodeModel updates OPENCODE_MODEL and rejects invalid models', () => {
  const sample = 'name = "qsl-opencode-pr-reviewer"\n[vars]\nOPENCODE_MODEL = "glm-5.2"\n';
  const updated = updateWranglerOpenCodeModel(sample, 'glm-5.3');
  assert.match(updated, /OPENCODE_MODEL = "glm-5\.3"/);
  assert.throws(() => updateWranglerOpenCodeModel(sample, 'deepseek-v4'), /Refusing invalid/);
  assert.throws(() => updateWranglerOpenCodeModel(sample, 'replace-with-opencode-model'), /Refusing invalid/);
});

test('selectLatestOpenCodeKimiModel and updateWranglerCrossReviewModel track latest Kimi flagship', () => {
  const latest = selectLatestOpenCodeKimiModel([
    'opencode-go/kimi-k2.5',
    'opencode-go/kimi-k3',
    'opencode-go/kimi-k3.1-pro',
    'opencode-go/kimi-k3.2-preview',
    'opencode-go/deepseek-v4-pro',
  ]);
  assert.equal(latest, 'kimi-k3.1-pro');
  assert.equal(isNewerKimiModel('kimi-k3.1-pro', 'kimi-k3'), true);
  assert.equal(isNewerKimiModel('kimi-k3', 'kimi-k3.1-pro'), false);
  const sample = '[vars]\nOPENCODE_MODEL = "glm-5.3"\nOPENCODE_CROSS_REVIEW_MODEL = "kimi-k3"\n';
  const updated = updateWranglerCrossReviewModel(sample, 'kimi-k3.1-pro');
  assert.match(updated, /OPENCODE_CROSS_REVIEW_MODEL = "kimi-k3\.1-pro"/);
});
