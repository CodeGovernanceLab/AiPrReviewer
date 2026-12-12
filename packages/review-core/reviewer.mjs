// Resilient code review facade (Chain-of-Responsibility + Health Map).
// External callers (Cloudflare Workers, local CLI, internal services) invoke
// `reviewer.review(request)` without knowing which model provider is healthy.

import {
  API_CHAIN_PROVIDERS,
  createHealthStore,
  expireStaleHealthEntries,
  isApiProviderAvailable,
  markApiProviderDown,
  markApiProviderUp,
  probeDeepSeekBalance,
} from './health.mjs';
import {
  classifyProviderFailureReason,
  executeReviewWithFallback,
  hasDeepSeekCredentials,
  hasGeminiCredentials,
  hasOpenCodeCredentials,
  isQuotaExhaustedError,
  runDeepSeekReview,
} from './provider.mjs';

export function resolveProviderOrder(env = {}, overrideOrder = null) {
  const raw = overrideOrder ?? env?.REVIEW_PROVIDER_ORDER ?? '';
  const list = Array.isArray(raw)
    ? raw
    : String(raw)
        .split(',')
        .map(item => item.trim().toLowerCase())
        .filter(Boolean);
  const valid = [...new Set(list.filter(name => API_CHAIN_PROVIDERS.includes(name)))];
  if (!valid.length) return [...API_CHAIN_PROVIDERS];
  // Strictly honor an explicit REVIEW_PROVIDER_ORDER so operators can reorder or restrict providers.
  return valid;
}

function isProviderConfigured(name, env) {
  if (name === 'opencode') return hasOpenCodeCredentials(env);
  if (name === 'deepseek') return hasDeepSeekCredentials(env);
  if (name === 'gemini') return hasGeminiCredentials(env);
  return false;
}

function isFailoverError(error) {
  if (!error) return false;
  if (isQuotaExhaustedError(error) || error?.retryable === true) return true;
  const status = Number(error?.status);
  return status === 401 || status === 402 || status === 403 || status === 429 || (status >= 500 && status <= 599);
}

/**
 * Create a self-healing code review client that transparently routes across
 * configured API providers (default: opencode -> deepseek -> gemini) using a
 * persistent or in-memory health map.
 */
export function createResilientReviewer({
  env = {},
  store = createHealthStore(env),
  fetchImpl = fetch,
  getGcpToken,
  providerOrder = null,
  now = () => Date.now(),
} = {}) {
  const workerProvider = String(env?.AI_REVIEW_PROVIDER || 'deepseek').trim().toLowerCase() || 'deepseek';
  const order = resolveProviderOrder(env, providerOrder);

  async function invokeSingleProvider(candidate, req) {
    if (candidate === 'opencode') {
      return executeReviewWithFallback(
        {
          ...req,
          env: { ...env, AI_REVIEW_PROVIDER: 'opencode' },
          ...(getGcpToken ? { getGcpToken } : {}),
        },
        fetchImpl
      );
    }
    if (candidate === 'deepseek') {
      const model = env.DEEPSEEK_MODEL || 'deepseek-flash';
      const verdict = await runDeepSeekReview(
        {
          apiKey: env.DEEPSEEK_API_KEY,
          baseUrl: env.DEEPSEEK_BASE_URL || 'https://api.deepseek.com/chat/completions',
          model,
          messages: req.messages,
        },
        fetchImpl
      );
      return { verdict, provider: 'deepseek', model };
    }
    if (candidate === 'gemini') {
      return executeReviewWithFallback(
        {
          ...req,
          env: { ...env, AI_REVIEW_PROVIDER: 'gemini' },
          ...(getGcpToken ? { getGcpToken } : {}),
        },
        fetchImpl
      );
    }
    throw new Error(`Unsupported provider in resilient chain: ${candidate}`);
  }

  return {
    store,
    order,

    configuredProviders() {
      return order.filter(name => isProviderConfigured(name, env));
    },

    async getHealth() {
      const nowMs = now();
      const map = await store.read();
      const configured = this.configuredProviders();
      return {
        nowMs,
        persistent: Boolean(store.persistent),
        configured,
        providers: map,
      };
    },

    async refreshHealth() {
      const nowMs = now();
      const expiry = await expireStaleHealthEntries(store, nowMs);
      let deepseekProbe = { checked: false, reason: 'not_configured' };
      if (hasDeepSeekCredentials(env)) {
        deepseekProbe = await probeDeepSeekBalance(
          { apiKey: env.DEEPSEEK_API_KEY, baseUrl: env.DEEPSEEK_BASE_URL },
          fetchImpl
        );
        if (deepseekProbe.checked) {
          if (deepseekProbe.available) {
            await markApiProviderUp(
              store,
              'deepseek',
              {
                ...(deepseekProbe.totalBalance != null ? { totalBalance: deepseekProbe.totalBalance } : {}),
                ...(deepseekProbe.currency ? { currency: deepseekProbe.currency } : {}),
              },
              nowMs
            );
          } else {
            await markApiProviderDown(store, 'deepseek', 'quota_exhausted', { nowMs });
          }
        }
      }
      return {
        nowMs,
        expired: expiry.expired,
        deepseekProbe,
        health: await store.read(),
      };
    },

    async review(req = {}) {
      const nowMs = now();
      const candidates = this.configuredProviders();
      if (!candidates.length) {
        const err = new Error('No API review provider credentials configured');
        err.status = 401;
        throw err;
      }

      const healthMap = await store.read();
      const attempts = [];
      const bypassHealth = req.forceAll === true;

      for (const candidate of candidates) {
        if (!bypassHealth && !isApiProviderAvailable(healthMap, candidate, nowMs)) {
          attempts.push({
            provider: candidate,
            status: 'skipped_down',
            reason: healthMap?.[candidate]?.reason || 'down',
            ...(Number(healthMap?.[candidate]?.untilMs) > 0 ? { untilMs: Number(healthMap[candidate].untilMs) } : {}),
          });
          continue;
        }
        try {
          const res = await invokeSingleProvider(candidate, req);
          await markApiProviderUp(store, candidate, { model: res.model }, nowMs);
          attempts.push({ provider: candidate, status: 'ok', model: res.model });
          const modelLabel = candidate === workerProvider ? res.model : `${candidate}:${res.model}`;
          return {
            verdict: res.verdict,
            provider: workerProvider,
            model: modelLabel,
            actualProvider: candidate,
            fallback: attempts.length > 1 || candidate !== workerProvider || res.fallback === true,
            attempts,
          };
        } catch (error) {
          const reason = classifyProviderFailureReason(error);
          const httpStatus = Number(error?.status);
          attempts.push({
            provider: candidate,
            status: 'failed',
            reason,
            ...(Number.isInteger(httpStatus) && httpStatus > 0 ? { httpStatus } : {}),
          });
          if (isFailoverError(error)) {
            await markApiProviderDown(store, candidate, reason, { nowMs });
            continue;
          }
          throw error;
        }
      }

      const summary = attempts
        .map(a => `${a.provider}(${a.reason || a.status})`)
        .join(', ');
      const err = new Error(`All configured API review providers unavailable: ${summary || 'none'}`);
      err.status = 429;
      err.quotaExhausted = true;
      err.attempts = attempts;
      throw err;
    },
  };
}
