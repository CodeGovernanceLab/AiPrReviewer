import { execFileSync } from 'node:child_process';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const UNIFIED_PROVIDER_SECRETS_ANY = Object.freeze([
  'DEEPSEEK_API_KEY',
  'GEMINI_API_KEY',
]);

export const TARGET_WORKERS = Object.freeze({
  qsl: Object.freeze({
    config: 'wrangler.qsl.toml',
    worker: 'qsl-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL',
    healthKvIdEnv: 'REVIEW_HEALTH_KV_ID_QSL',
    providerSecrets: ['DEEPSEEK_API_KEY'],
    providerSecretsAnyOf: UNIFIED_PROVIDER_SECRETS_ANY,
  }),
  gdei: Object.freeze({
    config: 'wrangler.gdei.toml',
    worker: 'gdei-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_GDEI',
    healthKvIdEnv: 'REVIEW_HEALTH_KV_ID_GDEI',
    providerSecrets: ['DEEPSEEK_API_KEY'],
    providerSecretsAnyOf: UNIFIED_PROVIDER_SECRETS_ANY,
  }),
  pigbibi: Object.freeze({
    config: 'wrangler.pigbibi.toml',
    worker: 'pigbibi-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_PIGBIBI',
    healthKvIdEnv: 'REVIEW_HEALTH_KV_ID_PIGBIBI',
    providerSecrets: ['DEEPSEEK_API_KEY'],
    providerSecretsAnyOf: UNIFIED_PROVIDER_SECRETS_ANY,
  }),
  cgl: Object.freeze({
    config: 'wrangler.cgl.toml',
    worker: 'cgl-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_CGL',
    healthKvIdEnv: 'REVIEW_HEALTH_KV_ID_CGL',
    providerSecrets: ['DEEPSEEK_API_KEY'],
    providerSecretsAnyOf: UNIFIED_PROVIDER_SECRETS_ANY,
  }),
  'qsl-opencode': Object.freeze({
    config: 'wrangler.qsl-opencode.toml',
    worker: 'qsl-opencode-pr-reviewer',
    githubAppIdEnv: 'QSL_OPENCODE_GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL_OPENCODE',
    providerSecrets: ['OPENCODE_API_KEY'],
  }),
  'gdei-opencode': Object.freeze({
    config: 'wrangler.gdei-opencode.toml',
    worker: 'gdei-opencode-pr-reviewer',
    githubAppIdEnv: 'GDEI_OPENCODE_GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_GDEI_OPENCODE',
    providerSecrets: ['OPENCODE_API_KEY'],
  }),
  'pigbibi-opencode': Object.freeze({
    config: 'wrangler.pigbibi-opencode.toml',
    worker: 'pigbibi-opencode-pr-reviewer',
    githubAppIdEnv: 'PIGBIBI_OPENCODE_GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_PIGBIBI_OPENCODE',
    providerSecrets: ['OPENCODE_API_KEY'],
  }),
  'cgl-opencode': Object.freeze({
    config: 'wrangler.cgl-opencode.toml',
    worker: 'cgl-opencode-pr-reviewer',
    githubAppIdEnv: 'CGL_OPENCODE_GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_CGL_OPENCODE',
    providerSecrets: ['OPENCODE_API_KEY'],
  }),
});

export const REQUIRED_BASE_SECRETS = Object.freeze([
  'GITHUB_WEBHOOK_SECRET',
  'GITHUB_APP_PRIVATE_KEY',
]);

export function parseSecretListOutput(rawStdout) {
  const parsed = JSON.parse(String(rawStdout || '').trim() || '[]');
  if (!Array.isArray(parsed)) {
    throw new Error('wrangler secret list output must be a JSON array');
  }
  return parsed
    .map(item => (item && typeof item.name === 'string' ? item.name.trim() : ''))
    .filter(Boolean);
}

export function validateDeployPreconditions({
  target,
  env = {},
  secretNames = [],
  allowBootstrap = false,
}) {
  const spec = TARGET_WORKERS[target];
  if (!spec) {
    throw new Error(`Unknown worker target "${target}". Expected one of: ${Object.keys(TARGET_WORKERS).join(', ')}`);
  }

  const accountId = String(env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  if (!accountId) {
    throw new Error(
      `Refusing deploy of ${spec.worker}: CLOUDFLARE_ACCOUNT_ID must be set explicitly (multi-account safety guard)`
    );
  }

  const expectedKey = spec.expectedAccountEnv;
  const expectedAccountId = String(env[expectedKey] || '').trim();
  if (expectedAccountId && expectedAccountId !== accountId) {
    throw new Error(
      `Refusing deploy of ${spec.worker}: CLOUDFLARE_ACCOUNT_ID (${accountId}) does not match ${expectedKey} (${expectedAccountId})`
    );
  }

  const agentProjectId = spec.agentProjectIdEnv
    ? String(env[spec.agentProjectIdEnv] || '').trim()
    : '';
  if (agentProjectId && !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(agentProjectId)) {
    throw new Error(
      `Refusing deploy of ${spec.worker}: ${spec.agentProjectIdEnv} has an invalid GCP project ID`
    );
  }

  const healthKvId = String(
    (spec.healthKvIdEnv ? env[spec.healthKvIdEnv] : '') || env.REVIEW_HEALTH_KV_ID || ''
  ).trim();
  if (healthKvId && !/^[0-9a-f]{32}$/i.test(healthKvId)) {
    throw new Error(
      `Refusing deploy of ${spec.worker}: REVIEW_HEALTH_KV_ID must be a 32-char hex Cloudflare KV namespace ID`
    );
  }

  if (!allowBootstrap) {
    const missingVariables = [spec.githubAppIdEnv, spec.agentProjectIdEnv]
      .filter(Boolean)
      .filter(name => !String(env[name] || '').trim());
    if (missingVariables.length) {
      throw new Error(
        `Refusing deploy of ${spec.worker} to account ${accountId}: missing required variables [${missingVariables.join(', ')}]`
      );
    }

    const present = new Set(secretNames);
    const missingBase = REQUIRED_BASE_SECRETS.filter(name => !present.has(name));
    if (missingBase.length) {
      throw new Error(
        `Refusing deploy of ${spec.worker} to account ${accountId}: missing required secrets [${missingBase.join(', ')}] (pass --allow-bootstrap only for initial setup)`
      );
    }
    if (Array.isArray(spec.providerSecretsAnyOf) && spec.providerSecretsAnyOf.length) {
      const hasAnyProvider = spec.providerSecretsAnyOf.some(name => present.has(name));
      if (!hasAnyProvider) {
        throw new Error(
          `Refusing deploy of ${spec.worker} to account ${accountId}: missing required provider secrets [${spec.providerSecrets.join(', ')}] (or any of ${spec.providerSecretsAnyOf.join(', ')})`
        );
      }
    } else {
      const missingProvider = spec.providerSecrets.filter(name => !present.has(name));
      if (missingProvider.length) {
        throw new Error(
          `Refusing deploy of ${spec.worker} to account ${accountId}: missing required provider secrets [${missingProvider.join(', ')}]`
        );
      }
    }
  }

  return {
    ...spec,
    githubAppId: String(env[spec.githubAppIdEnv] || '').trim(),
    agentProjectId,
    healthKvId,
  };
}

export function renderWranglerConfigWithKv(baseConfigText, healthKvId = '') {
  const id = String(healthKvId || '').trim();
  if (!id) return baseConfigText;
  if (!/^[0-9a-f]{32}$/i.test(id)) {
    throw new Error('REVIEW_HEALTH_KV_ID must be a 32-char hex Cloudflare KV namespace ID');
  }
  const suffix = `\n[[kv_namespaces]]\nbinding = "REVIEW_HEALTH_KV"\nid = "${id}"\n`;
  return `${String(baseConfigText || '').trimEnd()}\n${suffix}`;
}

export function buildDeployArgs(configPath, githubAppId, agentProjectId = '') {
  const args = [
    'deploy',
    '-c',
    configPath,
    '--keep-vars',
    '--var',
    `GITHUB_APP_ID:${githubAppId}`,
  ];
  if (agentProjectId) {
    args.push('--var', `GEMINI_AGENT_PROJECT_ID:${agentProjectId}`);
  }
  return args;
}

export function sanitizeCloudflareApiToken(rawToken) {
  const token = String(rawToken || '').trim();
  if (!token) {
    throw new Error('Refusing deploy: CLOUDFLARE_API_TOKEN must be set explicitly');
  }
  if (!/^[!-~]{16,256}$/.test(token)) {
    throw new Error(
      `Refusing deploy: CLOUDFLARE_API_TOKEN contains invalid header characters or unexpected length (len=${token.length})`
    );
  }
  return token;
}

export function runDeployCli(argv = process.argv.slice(2), env = process.env) {
  const flags = new Set(argv.filter(a => a.startsWith('--')));
  const positional = argv.filter(a => !a.startsWith('--'));
  const target = positional[0] || '';
  const dryRun = flags.has('--dry-run');
  const allowBootstrap = flags.has('--allow-bootstrap');

  const spec = TARGET_WORKERS[target];
  if (!spec) {
    validateDeployPreconditions({ target, env, secretNames: [], allowBootstrap });
  }

  const accountId = String(env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  if (!accountId) {
    validateDeployPreconditions({ target, env, secretNames: [], allowBootstrap });
  }
  const apiToken = sanitizeCloudflareApiToken(env.CLOUDFLARE_API_TOKEN);
  const wranglerEnv = {
    ...env,
    CLOUDFLARE_ACCOUNT_ID: accountId,
    CLOUDFLARE_API_TOKEN: apiToken,
  };

  const workflowDir = dirname(fileURLToPath(import.meta.url));
  let secretNames = [];
  if (!allowBootstrap) {
    const rawSecrets = execFileSync(
      'wrangler',
      ['secret', 'list', '--name', spec.worker, '--format', 'json'],
      { cwd: workflowDir, env: wranglerEnv, encoding: 'utf8' }
    );
    secretNames = parseSecretListOutput(rawSecrets);
  }

  const validated = validateDeployPreconditions({ target, env, secretNames, allowBootstrap });
  const baseConfigPath = resolve(workflowDir, spec.config);

  if (dryRun) {
    console.log(JSON.stringify({
      status: 'guard_passed_dry_run',
      worker: spec.worker,
      config: spec.config,
      secretCount: secretNames.length,
      healthKvBound: Boolean(validated.healthKvId),
    }));
    return;
  }

  let effectiveConfigPath = baseConfigPath;
  let tempConfigPath = null;
  if (validated.healthKvId) {
    const rendered = renderWranglerConfigWithKv(readFileSync(baseConfigPath, 'utf8'), validated.healthKvId);
    tempConfigPath = resolve(workflowDir, `.wrangler.${target}.deploy.${process.pid}.toml`);
    writeFileSync(tempConfigPath, rendered, 'utf8');
    effectiveConfigPath = tempConfigPath;
  }

  try {
    execFileSync(
      'wrangler',
      buildDeployArgs(effectiveConfigPath, validated.githubAppId, validated.agentProjectId),
      { cwd: workflowDir, env: wranglerEnv, stdio: 'inherit' }
    );
  } finally {
    if (tempConfigPath) {
      try {
        unlinkSync(tempConfigPath);
      } catch {
        // Ignore temp cleanup errors.
      }
    }
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runDeployCli();
}


