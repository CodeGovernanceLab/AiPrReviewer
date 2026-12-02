import { readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const GLM_VERSION_RE = /^(?:opencode-go\/)?glm-(\d+)(?:\.(\d+))?(?:\.(\d+))?$/i;

export function parseGlmVersion(modelId) {
  const text = String(modelId || '').trim();
  if (!text || /deepseek/i.test(text) || /flash|lite|mini|preview|beta/i.test(text)) return null;
  const match = GLM_VERSION_RE.exec(text);
  if (!match) return null;
  return [Number(match[1]), Number(match[2] || 0), Number(match[3] || 0)];
}

export function compareVersions(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function selectLatestOpenCodeGlmModel(modelIds = []) {
  let best = null;
  for (const rawId of modelIds) {
    const version = parseGlmVersion(rawId);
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

export async function fetchOpenCodeModels({
  catalogUrl = 'https://models.dev/api.json',
} = {}, fetchImpl = fetch) {
  const res = await fetchImpl(catalogUrl, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`Model catalog request failed with HTTP ${res.status}`);
  const data = await res.json();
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
    const current = /^OPENCODE_MODEL\s*=\s*"([^"]*)"/m.exec(before)?.[1] || '';
    if (!isNewerGlmModel(latest, current)) continue;
    const after = updateWranglerOpenCodeModel(before, latest);
    if (after !== before) {
      if (write) writeFileSync(abs, after, 'utf8');
      changes.push({ file: rel, from: current, to: latest });
    }
  }
  console.log(JSON.stringify({ latest, changed: changes.length > 0, changes }, null, 2));
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runCli().catch(error => {
    console.error(error?.message || String(error));
    process.exitCode = 1;
  });
}
