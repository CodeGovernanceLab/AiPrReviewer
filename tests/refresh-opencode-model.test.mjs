import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isNewerGlmModel,
  selectLatestOpenCodeGlmModel,
  updateWranglerOpenCodeModel,
} from '../scripts/refresh-opencode-model.mjs';

test('selectLatestOpenCodeGlmModel picks highest bare flagship GLM and ignores flash/deepseek', () => {
  const latest = selectLatestOpenCodeGlmModel([
    'opencode-go/deepseek-v4',
    'opencode-go/glm-5.2',
    'opencode-go/glm-5.3-flash',
    'opencode-go/glm-5.3',
    'glm-5.1',
  ]);
  assert.equal(latest, 'glm-5.3');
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
