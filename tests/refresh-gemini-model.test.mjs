import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isNewerGeminiModel,
  selectLatestGeminiFallbackModel,
  selectLatestGeminiPrimaryModel,
  updateWranglerVar,
} from '../scripts/refresh-gemini-model.mjs';

test('selectLatestGeminiPrimaryModel picks newest active Flash model within rate cap and rejects expensive/deprecated/preview variants', () => {
  const catalog = {
    'gemini-4-neon': { cost: { input: 3.0, output: 15.0 }, release_date: '2026-11-18' },
    'gemini-4-hydrogen': { cost: { input: 1.5, output: 7.5 }, release_date: '2026-11-12' },
    'gemini-3.9-flash-preview': { cost: { input: 0.75, output: 3.75 }, release_date: '2026-11-01' },
    'gemini-3.8-flash': { cost: { input: 0.75, output: 3.75 }, release_date: '2026-09-02' },
    'gemini-3.7-flash': { cost: { input: 0.75, output: 3.75 }, release_date: '2026-08-13', status: 'deprecated' },
    'gemini-3.5-flash-lite': { cost: { input: 0.3, output: 2.5 }, release_date: '2026-07-21' },
    'gemini-2.5-flash': { cost: { input: 0.3, output: 2.5 }, release_date: '2025-06-17', status: 'deprecated' },
  };
  const primary = selectLatestGeminiPrimaryModel(catalog);
  assert.equal(primary?.id, 'gemini-3.8-flash');
  assert.deepEqual(primary?.cost, { input: 0.75, output: 3.75 });

  const fallback = selectLatestGeminiFallbackModel(catalog);
  assert.equal(fallback?.id, 'gemini-3.5-flash-lite');
  assert.deepEqual(fallback?.cost, { input: 0.3, output: 2.5 });
});

test('isNewerGeminiModel enforces strict version upgrades and refuses downgrades', () => {
  assert.equal(isNewerGeminiModel('gemini-3.9-flash', 'gemini-3.8-flash'), true);
  assert.equal(isNewerGeminiModel('gemini-4-flash', 'gemini-3.8-flash'), true);
  assert.equal(isNewerGeminiModel('gemini-3.8-flash', 'gemini-3.8-flash'), false);
  assert.equal(isNewerGeminiModel('gemini-3.6-flash', 'gemini-3.8-flash'), false);
  assert.equal(isNewerGeminiModel('gemini-4-flash-preview', 'gemini-3.8-flash'), false);
});

test('updateWranglerVar updates GEMINI_MODEL safely and rejects preview/invalid values', () => {
  const sample = 'name = "qsl-pr-reviewer"\n[vars]\nGEMINI_MODEL = "gemini-3.6-flash"\nGEMINI_FALLBACK_MODEL = "gemini-3.1-flash-lite"\n';
  const updated = updateWranglerVar(sample, 'GEMINI_MODEL', 'gemini-3.8-flash');
  assert.match(updated, /GEMINI_MODEL = "gemini-3\.8-flash"/);
  assert.throws(() => updateWranglerVar(sample, 'GEMINI_MODEL', 'gemini-4-flash-preview'), /Refusing invalid/);
  assert.throws(() => updateWranglerVar(sample, 'GEMINI_MODEL', 'deepseek-flash'), /Refusing invalid/);
});
