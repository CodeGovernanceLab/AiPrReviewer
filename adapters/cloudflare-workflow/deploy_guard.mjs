import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const TARGET_WORKERS = Object.freeze({
  qsl: Object.freeze({
    config: 'wrangler.qsl.toml',
    worker: 'qsl-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL',
    providerSecrets: ['DEEPSEEK_API_KEY'],
  }),
  gdei: Object.freeze({
    config: 'wrangler.gdei.toml',
    worker: 'gdei-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_GDEI',
    providerSecrets: ['DEEPSEEK_API_KEY'],
  }),
  pigbibi: Object.freeze({
    config: 'wrangler.pigbibi.toml',
    worker: 'pigbibi-pr-reviewer',
    githubAppIdEnv: 'GITHUB_APP_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_PIGBIBI',
    providerSecrets: ['DEEPSEEK_API_KEY'],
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
  'qsl-gemini': Object.freeze({
    config: 'wrangler.qsl-gemini.toml',
    worker: 'qsl-gemini-pr-reviewer',
    githubAppIdEnv: 'QSL_GEMINI_GITHUB_APP_ID',
    agentProjectIdEnv: 'QSL_GEMINI_AGENT_PROJECT_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL_GEMINI',
    providerSecrets: ['GEMINI_API_KEY', 'GEMINI_AGENT_SERVICE_ACCOUNT_JSON'],
  }),
  'gdei-gemini': Object.freeze({
    config: 'wrangler.gdei-gemini.toml',
    worker: 'gdei-gemini-pr-reviewer',
    githubAppIdEnv: 'GDEI_GEMINI_GITHUB_APP_ID',
    agentProjectIdEnv: 'GDEI_GEMINI_AGENT_PROJECT_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_GDEI_GEMINI',
    providerSecrets: ['GEMINI_API_KEY', 'GEMINI_AGENT_SERVICE_ACCOUNT_JSON'],
  }),
  'pigbibi-gemini': Object.freeze({
    config: 'wrangler.pigbibi-gemini.toml',
    worker: 'pigbibi-gemini-pr-reviewer',
    githubAppIdEnv: 'PIGBIBI_GEMINI_GITHUB_APP_ID',
    agentProjectIdEnv: 'PIGBIBI_GEMINI_AGENT_PROJECT_ID',
    expectedAccountEnv: 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_PIGBIBI_GEMINI',
    providerSecrets: ['GEMINI_API_KEY', 'GEMINI_AGENT_SERVICE_ACCOUNT_JSON'],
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
    const missingProvider = spec.providerSecrets.filter(name => !present.has(name));
    if (missingProvider.length) {
      throw new Error(
        `Refusing deploy of ${spec.worker} to account ${accountId}: missing required provider secrets [${missingProvider.join(', ')}]`
      );
    }
  }

  return {
    ...spec,
    githubAppId: String(env[spec.githubAppIdEnv] || '').trim(),
    agentProjectId,
  };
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
  const configPath = resolve(workflowDir, spec.config);

  if (dryRun) {
    console.log(JSON.stringify({ status: 'guard_passed_dry_run', worker: spec.worker, config: spec.config, secretCount: secretNames.length }));
    return;
  }

  execFileSync(
    'wrangler',
    buildDeployArgs(configPath, validated.githubAppId, validated.agentProjectId),
    { cwd: workflowDir, env: wranglerEnv, stdio: 'inherit' }
  );
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runDeployCli();
}


