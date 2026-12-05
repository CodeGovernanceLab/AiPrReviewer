import { readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const GLM_VERSION_RE = /^(?:opencode-go\/)?glm-(\d+)(?:\.(\d+))?(?:\.(\d+))?$/i;
const KIMI_VERSION_RE = /^(?:opencode-go\/)?kimi-k(\d+)(?:\.(\d+))?(?:\.(\d+))?(-pro)?$/i;

// Default minimum OpenCode Go monthly allowance (USD on the base Go plan)
// required before automated refresh recommends a model. Excludes newly launched
// models without bulk-discount pools (e.g. $15/mo on Go vs $200/mo for glm-5.3
// and $60/mo for kimi-k3.1-pro).
export const MIN_OPENCODE_GO_MONTHLY_USAGE = 60;
export const DEFERRED_GLM_MODELS = new Set();

export function parseGlmVersion(modelId) {
  const text = String(modelId || '').trim();
  if (!text || /deepseek/i.test(text) || /flash|lite|mini|preview|beta|free/i.test(text)) return null;
  const match = GLM_VERSION_RE.exec(text);
  if (!match) return null;
  return [Number(match[1]), Number(match[2] || 0), Number(match[3] || 0)];
}

export function parseKimiVersion(modelId) {
  const text = String(modelId || '').trim();
  if (!text || /deepseek/i.test(text) || /flash|lite|mini|preview|beta|free/i.test(text)) return null;
  const match = KIMI_VERSION_RE.exec(text);
  if (!match) return null;
  return [Number(match[1]), Number(match[2] || 0), Number(match[3] || 0), match[4] ? 1 : 0];
}

export function compareVersions(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (a[i] || 0) - (b[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function isEligibleByMonthlyUsage(entry, minMonthlyUsage) {
  if (!entry || typeof entry === 'string') return true;
  if (!Number.isFinite(minMonthlyUsage) || minMonthlyUsage <= 0) return true;
  const usage = entry?.go?.monthly_usage?.go;
  if (typeof usage !== 'number') return true;
  return usage >= minMonthlyUsage;
}

function modelIdOf(entry) {
  return typeof entry === 'string' ? entry : String(entry?.id || '');
}

export function selectLatestOpenCodeGlmModel(
  modelEntries = [],
  { deferredModels = DEFERRED_GLM_MODELS, minMonthlyUsage = MIN_OPENCODE_GO_MONTHLY_USAGE } = {}
) {
  const deferred = new Set(
    [...(deferredModels || [])].map(id => String(id || '').trim().toLowerCase()).filter(Boolean)
  );
  let best = null;
  for (const entry of modelEntries) {
    if (!isEligibleByMonthlyUsage(entry, minMonthlyUsage)) continue;
    const rawId = modelIdOf(entry);
    const version = parseGlmVersion(rawId);
    if (!version) continue;
    const bare = String(rawId).trim().replace(/^opencode-go\//i, '');
    if (deferred.has(bare.toLowerCase())) continue;
    if (!best || compareVersions(version, best.version) > 0) {
      best = { id: bare, version };
    }
  }
  return best ? best.id : null;
}

export function selectLatestOpenCodeKimiModel(
  modelEntries = [],
  { minMonthlyUsage = MIN_OPENCODE_GO_MONTHLY_USAGE } = {}
) {
  let best = null;
  for (const entry of modelEntries) {
    if (!isEligibleByMonthlyUsage(entry, minMonthlyUsage)) continue;
    const rawId = modelIdOf(entry);
    const version = parseKimiVersion(rawId);
    if (!version) continue;
    const bare = String(rawId).trim().replace(/^opencode-go\//i, '');
    if (!best || compareVersions(version, best.version) > 0) {
      best = { id: bare, version };
    }
  }
  return best ? best.id : null;
}

export function isNewerGlmModel(candidateModel, currentModel) {
  const candidateVersion = parseGlmVersion(candidateModel);
  if (!candidateVersion) return false;
  const currentVersion = parseGlmVersion(currentModel);
  if (!currentVersion) return true;
  return compareVersions(candidateVersion, currentVersion) > 0;
}

export function isNewerKimiModel(candidateModel, currentModel) {
  const candidateVersion = parseKimiVersion(candidateModel);
  if (!candidateVersion) return false;
  const currentVersion = parseKimiVersion(currentModel);
  if (!currentVersion) return true;
  return compareVersions(candidateVersion, currentVersion) > 0;
}

export function updateWranglerOpenCodeModel(content, newModel) {
  if (!newModel || /deepseek/i.test(newModel) || /^replace-with-/i.test(newModel)) {
    throw new Error(`Refusing invalid OPENCODE_MODEL: ${newModel}`);
  }
  const replaced = content.replace(
    /^OPENCODE_MODEL\s*=\s*"[^"]*"/m,
    `OPENCODE_MODEL = "${newModel}"`
  );
  if (replaced === content && !content.includes(`OPENCODE_MODEL = "${newModel}"`)) {
    throw new Error('Could not locate OPENCODE_MODEL line in wrangler config');
  }
  return replaced;
}

export function updateWranglerCrossReviewModel(content, newModel) {
  if (!newModel || /deepseek/i.test(newModel) || /^replace-with-/i.test(newModel)) {
    throw new Error(`Refusing invalid OPENCODE_CROSS_REVIEW_MODEL: ${newModel}`);
  }
  const replaced = content.replace(
    /^OPENCODE_CROSS_REVIEW_MODEL\s*=\s*"[^"]*"/m,
    `OPENCODE_CROSS_REVIEW_MODEL = "${newModel}"`
  );
  if (replaced === content && !content.includes(`OPENCODE_CROSS_REVIEW_MODEL = "${newModel}"`)) {
    throw new Error('Could not locate OPENCODE_CROSS_REVIEW_MODEL line in wrangler config');
  }
  return replaced;
}

export async function fetchOpenCodeModels({
  catalogUrl = 'https://opencode.ai/inference/go/v1/models',
} = {}, fetchImpl = fetch) {
  const res = await fetchImpl(catalogUrl, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`Model catalog request failed with HTTP ${res.status}`);
  const data = await res.json();
  if (Array.isArray(data?.data)) {
    return data.data;
  }
  const provider = data?.['opencode-go'] || data?.opencode || null;
  const modelsObj = provider?.models;
  if (!modelsObj || typeof modelsObj !== 'object') {
    throw new Error('OpenCode Go models section not found in catalog');
  }
  return Object.keys(modelsObj);
}

export async function runCli(argv = process.argv.slice(2), fetchImpl = fetch) {
  const write = argv.includes('--write');
  const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const modelIds = await fetchOpenCodeModels({}, fetchImpl);
  const latest = selectLatestOpenCodeGlmModel(modelIds);
  if (!latest) {
    throw new Error('No eligible flagship GLM model found in OpenCode Go catalog');
  }
  const latestCross = selectLatestOpenCodeKimiModel(modelIds);

  const targets = [
    'adapters/cloudflare-workflow/wrangler.qsl-opencode.toml',
    'adapters/cloudflare-workflow/wrangler.gdei-opencode.toml',
    'adapters/cloudflare-workflow/wrangler.pigbibi-opencode.toml',
    'adapters/cloudflare-workflow/wrangler.cgl-opencode.toml',
  ];
  const changes = [];
  for (const rel of targets) {
    const abs = resolve(rootDir, rel);
    const before = readFileSync(abs, 'utf8');
    let next = before;
    const current = /^OPENCODE_MODEL\s*=\s*"([^"]*)"/m.exec(next)?.[1] || '';
    if (isNewerGlmModel(latest, current)) {
      next = updateWranglerOpenCodeModel(next, latest);
      changes.push({ file: rel, key: 'OPENCODE_MODEL', from: current, to: latest });
    }
    const currentCross = /^OPENCODE_CROSS_REVIEW_MODEL\s*=\s*"([^"]*)"/m.exec(next)?.[1] || '';
    if (currentCross && latestCross && isNewerKimiModel(latestCross, currentCross)) {
      next = updateWranglerCrossReviewModel(next, latestCross);
      changes.push({ file: rel, key: 'OPENCODE_CROSS_REVIEW_MODEL', from: currentCross, to: latestCross });
    }
    if (next !== before && write) {
      writeFileSync(abs, next, 'utf8');
    }
  }
  console.log(JSON.stringify({ latest, latestCross, changed: changes.length > 0, changes }, null, 2));
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runCli().catch(error => {
    console.error(error?.message || String(error));
    process.exitCode = 1;
  });
}
