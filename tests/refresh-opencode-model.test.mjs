import test from 'node:test';
import assert from 'node:assert/strict';
import {
  selectLatestOpenCodeGlmModel,
  updateWranglerOpenCodeModel,
} from '../scripts/refresh-opencode-model.mjs';

test('selectLatestOpenCodeGlmModel picks highest flagship GLM and ignores flash/deepseek', () => {
  const latest = selectLatestOpenCodeGlmModel([
    'opencode-go/deepseek-v4',
    'opencode-go/glm-5.2',
    'opencode-go/glm-5.3-flash',
    'opencode-go/glm-5.3',
    'glm-5.1',
  ]);
  assert.equal(latest, 'opencode-go/glm-5.3');
});

test('updateWranglerOpenCodeModel updates OPENCODE_MODEL and rejects invalid models', () => {
  const sample = 'name = "qsl-opencode-pr-reviewer"\n[vars]\nOPENCODE_MODEL = "opencode-go/glm-5.2"\n';
  const updated = updateWranglerOpenCodeModel(sample, 'opencode-go/glm-5.3');
  assert.match(updated, /OPENCODE_MODEL = "opencode-go\/glm-5\.3"/);
  assert.throws(() => updateWranglerOpenCodeModel(sample, 'opencode-go/deepseek-v4'), /Refusing invalid/);
  assert.throws(() => updateWranglerOpenCodeModel(sample, 'replace-with-opencode-model'), /Refusing invalid/);
});
