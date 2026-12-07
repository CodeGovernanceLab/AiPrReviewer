import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const GEMINI_PRIMARY_RE = /^gemini-(\d+(?:\.\d+)*)-(?:flash|hydrogen)$/i;
const GEMINI_FALLBACK_RE = /^gemini-(\d+(?:\.\d+)*)-flash-lite$/i;
const EXCLUDED_MODEL_RE = /(?:^|-)(?:preview|alpha|beta|exp|free|latest|embedding|tts|image|live|audio|robotics)(?:$|-)/i;

// Cost-efficiency caps (USD per 1M tokens) for Paid Tier 1 PR review fallback.
// Keeps automatic recommendations in the high-value Flash tier (e.g. gemini-3.8-flash
// at $0.75/$3.75) and never auto-promotes into expensive Pro/Neon models ($3/$15+).
export const PRIMARY_RATE_CAP = Object.freeze({ input: 1.0, output: 5.0 });
export const FALLBACK_RATE_CAP = Object.freeze({ input: 0.4, output: 3.0 });

export const UNIFIED_WRANGLER_TARGETS = Object.freeze([
  'adapters/cloudflare-workflow/wrangler.qsl.toml',
  'adapters/cloudflare-workflow/wrangler.gdei.toml',
  'adapters/cloudflare-workflow/wrangler.pigbibi.toml',
  'adapters/cloudflare-workflow/wrangler.cgl.toml',
]);

export function parseGeminiVersion(modelId, pattern) {
  const text = String(modelId || '').trim();
  if (!text || EXCLUDED_MODEL_RE.test(text)) return null;
  const match = pattern.exec(text);
  if (!match) return null;
  return match[1].split('.').map(part => Number.parseInt(part, 10) || 0);
}

export function compareVersions(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (a[i] || 0) - (b[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function isWithinRateCap(meta, cap) {
  if (!meta || typeof meta !== 'object') return false;
  if (String(meta.status || '').toLowerCase() === 'deprecated') return false;
  const input = meta?.cost?.input;
  const output = meta?.cost?.output;
  if (typeof input !== 'number' || typeof output !== 'number') return false;
  if (!Number.isFinite(input) || !Number.isFinite(output) || input <= 0 || output <= 0) return false;
  return input <= cap.input && output <= cap.output;
}

function selectBestGeminiModel(modelsObj, pattern, cap) {
  if (!modelsObj || typeof modelsObj !== 'object') return null;
  let best = null;
  for (const [id, meta] of Object.entries(modelsObj)) {
    const version = parseGeminiVersion(id, pattern);
    if (!version) continue;
    if (!isWithinRateCap(meta, cap)) continue;
    const releaseDate = typeof meta?.release_date === 'string' ? meta.release_date : '';
    if (
      !best
      || compareVersions(version, best.version) > 0
      || (compareVersions(version, best.version) === 0 && releaseDate.localeCompare(best.releaseDate) > 0)
    ) {
      best = {
        id: String(id).trim(),
        version,
        releaseDate,
        cost: { input: meta.cost.input, output: meta.cost.output },
      };
    }
  }
  return best;
}

export function selectLatestGeminiPrimaryModel(modelsObj, { rateCap = PRIMARY_RATE_CAP } = {}) {
  return selectBestGeminiModel(modelsObj, GEMINI_PRIMARY_RE, rateCap);
}

export function selectLatestGeminiFallbackModel(modelsObj, { rateCap = FALLBACK_RATE_CAP } = {}) {
  return selectBestGeminiModel(modelsObj, GEMINI_FALLBACK_RE, rateCap);
}

export function isNewerGeminiModel(candidateModel, currentModel, pattern = GEMINI_PRIMARY_RE) {
  const candidateVersion = parseGeminiVersion(candidateModel, pattern);
  if (!candidateVersion) return false;
  const currentVersion = parseGeminiVersion(currentModel, pattern);
  if (!currentVersion) return true;
  return compareVersions(candidateVersion, currentVersion) > 0;
}

export function updateWranglerVar(content, key, newValue) {
  if (!newValue || !/^gemini-[a-z0-9._-]+$/i.test(newValue) || EXCLUDED_MODEL_RE.test(newValue)) {
    throw new Error(`Refusing invalid ${key}: ${newValue}`);
  }
  const re = new RegExp(`^${key}\\s*=\\s*"[^"]*"`, 'm');
  const replaced = content.replace(re, `${key} = "${newValue}"`);
  if (replaced === content && !content.includes(`${key} = "${newValue}"`)) {
    throw new Error(`Could not locate ${key} line in wrangler config`);
  }
  return replaced;
}

export async function fetchGoogleModels({ catalogUrl = 'https://models.dev/api.json' } = {}, fetchImpl = fetch) {
  const res = await fetchImpl(catalogUrl, {
    headers: { Accept: 'application/json', 'User-Agent': 'ai-pr-reviewer-model-refresh/1.0' },
  });
  if (!res.ok) throw new Error(`Model catalog request failed with HTTP ${res.status}`);
  const data = await res.json();
  const models = data?.google?.models;
  if (!models || typeof models !== 'object') {
    throw new Error('Google models section not found in models.dev catalog');
  }
  return models;
}

export async function runCli(argv = process.argv.slice(2), fetchImpl = fetch) {
  const write = argv.includes('--write');
  const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const modelsObj = await fetchGoogleModels({}, fetchImpl);
  const primary = selectLatestGeminiPrimaryModel(modelsObj);
  if (!primary) {
    throw new Error('No eligible cost-capped Gemini primary Flash model found in catalog');
  }
  const fallback = selectLatestGeminiFallbackModel(modelsObj);

  const changes = [];
  for (const rel of UNIFIED_WRANGLER_TARGETS) {
    const abs = resolve(rootDir, rel);
    const before = readFileSync(abs, 'utf8');
    let next = before;
    const currentPrimary = /^GEMINI_MODEL\s*=\s*"([^"]*)"/m.exec(next)?.[1] || '';
    if (isNewerGeminiModel(primary.id, currentPrimary, GEMINI_PRIMARY_RE)) {
      next = updateWranglerVar(next, 'GEMINI_MODEL', primary.id);
      changes.push({ file: rel, key: 'GEMINI_MODEL', from: currentPrimary, to: primary.id });
    }
    const currentFallback = /^GEMINI_FALLBACK_MODEL\s*=\s*"([^"]*)"/m.exec(next)?.[1] || '';
    if (fallback && currentFallback && isNewerGeminiModel(fallback.id, currentFallback, GEMINI_FALLBACK_RE)) {
      next = updateWranglerVar(next, 'GEMINI_FALLBACK_MODEL', fallback.id);
      changes.push({ file: rel, key: 'GEMINI_FALLBACK_MODEL', from: currentFallback, to: fallback.id });
    }
    if (next !== before && write) {
      writeFileSync(abs, next, 'utf8');
    }
  }
  console.log(JSON.stringify({
    latestPrimary: primary.id,
    primaryCost: primary.cost,
    latestFallback: fallback?.id || null,
    fallbackCost: fallback?.cost || null,
    changed: changes.length > 0,
    changes,
  }, null, 2));
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runCli().catch(error => {
    console.error(error?.message || String(error));
    process.exitCode = 1;
  });
}
