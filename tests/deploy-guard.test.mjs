import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildDeployArgs,
  parseSecretListOutput,
  renderWranglerConfigWithKv,
  validateDeployPreconditions,
} from '../adapters/cloudflare-workflow/deploy_guard.mjs';
import { executeReviewWithFallback } from '../packages/review-core/provider.mjs';

test('deploy preserves dashboard-managed runtime variables', () => {
  assert.deepEqual(
    buildDeployArgs('/tmp/wrangler.toml', '1234567'),
    [
      'deploy',
      '-c',
      '/tmp/wrangler.toml',
      '--keep-vars',
      '--var',
      'GITHUB_APP_ID:1234567',
    ]
  );

  assert.deepEqual(
    buildDeployArgs('/tmp/wrangler.toml', '7654321', 'reviewer-project'),
    [
      'deploy',
      '-c',
      '/tmp/wrangler.toml',
      '--keep-vars',
      '--var',
      'GITHUB_APP_ID:7654321',
      '--var',
      'GEMINI_AGENT_PROJECT_ID:reviewer-project',
    ]
  );
});

test('deploy guard enforces explicit account id, expected target match, and bound secrets', () => {
  assert.throws(
    () => validateDeployPreconditions({ target: 'qsl', env: {}, secretNames: [] }),
    /CLOUDFLARE_ACCOUNT_ID must be set explicitly/
  );

  assert.throws(
    () => validateDeployPreconditions({
      target: 'qsl',
      env: {
        CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
        EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL: '00000000000000000000000000000002',
      },
      secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_ID', 'GITHUB_APP_PRIVATE_KEY', 'DEEPSEEK_API_KEY'],
    }),
    /does not match EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL/
  );

  assert.throws(
    () => validateDeployPreconditions({
      target: 'qsl',
      env: {
        CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
        GITHUB_APP_ID: '1234567',
      },
      secretNames: [],
    }),
    /missing required secrets/
  );

  assert.throws(
    () => validateDeployPreconditions({
      target: 'qsl',
      env: { CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001' },
      secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'DEEPSEEK_API_KEY'],
    }),
    /missing required variables \[GITHUB_APP_ID\]/
  );

  assert.throws(
    () => validateDeployPreconditions({
      target: 'qsl',
      env: {
        CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
        GITHUB_APP_ID: '1234567',
      },
      secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY'],
    }),
    /missing required provider secrets \[DEEPSEEK_API_KEY\]/
  );

  const spec = validateDeployPreconditions({
    target: 'qsl',
    env: {
      CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
      GITHUB_APP_ID: '1234567',
    },
    secretNames: parseSecretListOutput(JSON.stringify([
      { name: 'GITHUB_WEBHOOK_SECRET', type: 'secret_text' },
      { name: 'GITHUB_APP_PRIVATE_KEY', type: 'secret_text' },
      { name: 'DEEPSEEK_API_KEY', type: 'secret_text' },
    ])),
  });
  assert.equal(spec.worker, 'qsl-pr-reviewer');
  assert.equal(spec.config, 'wrangler.qsl.toml');
});

test('OpenCode primary targets require their own App ID and OpenCode key', () => {
  const baseSecrets = ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY'];
  const targets = [
    ['qsl-opencode', 'QSL_OPENCODE_GITHUB_APP_ID', 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_QSL_OPENCODE', 'qsl-opencode-pr-reviewer', 'wrangler.qsl-opencode.toml'],
    ['gdei-opencode', 'GDEI_OPENCODE_GITHUB_APP_ID', 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_GDEI_OPENCODE', 'gdei-opencode-pr-reviewer', 'wrangler.gdei-opencode.toml'],
    ['pigbibi-opencode', 'PIGBIBI_OPENCODE_GITHUB_APP_ID', 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_PIGBIBI_OPENCODE', 'pigbibi-opencode-pr-reviewer', 'wrangler.pigbibi-opencode.toml'],
    ['cgl-opencode', 'CGL_OPENCODE_GITHUB_APP_ID', 'EXPECTED_CLOUDFLARE_ACCOUNT_ID_CGL_OPENCODE', 'cgl-opencode-pr-reviewer', 'wrangler.cgl-opencode.toml'],
  ];

  for (const [target, appIdEnv, accountEnv, worker, config] of targets) {
    const env = {
      CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
      [accountEnv]: '00000000000000000000000000000001',
      [appIdEnv]: '7654321',
    };
    const spec = validateDeployPreconditions({
      target,
      env,
      secretNames: [...baseSecrets, 'OPENCODE_API_KEY'],
    });
    assert.equal(spec.worker, worker);
    assert.equal(spec.config, config);
    assert.equal(spec.githubAppId, '7654321');

    assert.throws(
      () => validateDeployPreconditions({ target, env: { ...env, [appIdEnv]: '' }, secretNames: [...baseSecrets, 'OPENCODE_API_KEY'] }),
      new RegExp(`missing required variables \\[${appIdEnv}\\]`)
    );
    assert.throws(
      () => validateDeployPreconditions({ target, env, secretNames: [...baseSecrets, 'DEEPSEEK_API_KEY'] }),
      /missing required provider secrets \[OPENCODE_API_KEY\]/
    );
  }
});

test('OpenCode configs are primary and DeepSeek configs are fallback', async () => {
  for (const org of ['qsl', 'gdei', 'pigbibi', 'cgl']) {
    const opencode = readFileSync(
      new URL(`../adapters/cloudflare-workflow/wrangler.${org}-opencode.toml`, import.meta.url),
      'utf8'
    );
    assert.match(opencode, /AI_REVIEW_PROVIDER = "opencode"/);
    assert.match(opencode, /AI_REVIEW_PROVIDER_ROLE = "primary"/);
    const configuredModel = /OPENCODE_MODEL = "([^"]*)"/.exec(opencode)?.[1] || '';
    assert.ok(configuredModel.trim(), 'OPENCODE_MODEL must be present and non-empty');
    assert.doesNotMatch(opencode, /DEEPSEEK_MODEL|GEMINI_/);
    assert.doesNotMatch(opencode, /ROUTE_STATE_KV/);

    let inferenceCalls = 0;
    await assert.rejects(
      () => executeReviewWithFallback({
        env: {
          AI_REVIEW_PROVIDER: 'opencode',
          OPENCODE_API_KEY: 'sk-opencode-synthetic',
          OPENCODE_MODEL: 'replace-with-opencode-model',
        },
        messages: { system: 'review', user: 'diff' },
      }, async () => {
        inferenceCalls += 1;
        throw new Error('inference must not run');
      }),
      /OPENCODE_MODEL must not be a placeholder/
    );
    assert.equal(inferenceCalls, 0);

    const deepseek = readFileSync(
      new URL(`../adapters/cloudflare-workflow/wrangler.${org}.toml`, import.meta.url),
      'utf8'
    );
    assert.match(deepseek, /AI_REVIEW_PROVIDER = "deepseek"/);
    assert.match(deepseek, /AI_REVIEW_PROVIDER_ROLE = "fallback"/);
    assert.match(deepseek, /FALLBACK_GRACE_MINUTES = "10"/);
    assert.match(deepseek, new RegExp(`${org}-opencode-reviewer\\[bot\\]`));
  }
});

test('sanitizeCloudflareApiToken trims valid tokens and rejects invalid header chars without echoing secret', async () => {
  const { sanitizeCloudflareApiToken } = await import('../adapters/cloudflare-workflow/deploy_guard.mjs');
  const valid = 'cf_token_1234567890_ABCDEF';
  assert.equal(sanitizeCloudflareApiToken(`  ${valid}\r\n`), valid);
  assert.throws(() => sanitizeCloudflareApiToken(''), /CLOUDFLARE_API_TOKEN must be set/);
  assert.throws(
    () => sanitizeCloudflareApiToken('bad\ntoken_secret_value_12345'),
    err => /invalid header characters/.test(err.message) && !err.message.includes('token_secret_value'),
  );
  assert.throws(() => sanitizeCloudflareApiToken('short'), /unexpected length/);
});

test('deploy guard supports unified providerSecretsAnyOf and optional per-target REVIEW_HEALTH_KV_ID injection', () => {
  const baseEnv = {
    CLOUDFLARE_ACCOUNT_ID: '00000000000000000000000000000001',
    GITHUB_APP_ID: '1234567',
    REVIEW_HEALTH_KV_ID_CGL: '0123456789abcdef0123456789abcdef',
  };
  const spec = validateDeployPreconditions({
    target: 'cgl',
    env: baseEnv,
    secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GEMINI_API_KEY'],
  });
  assert.equal(spec.healthKvId, '0123456789abcdef0123456789abcdef');

  // OPENCODE_API_KEY alone (without model) is not sufficient on unified fallback targets.
  assert.throws(
    () => validateDeployPreconditions({
      target: 'cgl',
      env: baseEnv,
      secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'OPENCODE_API_KEY'],
    }),
    /missing required provider secrets/
  );

  assert.throws(
    () => validateDeployPreconditions({
      target: 'cgl',
      env: { ...baseEnv, REVIEW_HEALTH_KV_ID_CGL: 'not-a-valid-kv-id' },
      secretNames: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GEMINI_API_KEY'],
    }),
    /REVIEW_HEALTH_KV_ID must be a 32-char hex/
  );

  const rendered = renderWranglerConfigWithKv('name = "cgl-pr-reviewer"\n', '0123456789abcdef0123456789abcdef');
  assert.match(rendered, /\[\[kv_namespaces\]\]/);
  assert.match(rendered, /binding = "REVIEW_HEALTH_KV"/);
  assert.match(rendered, /id = "0123456789abcdef0123456789abcdef"/);
});
