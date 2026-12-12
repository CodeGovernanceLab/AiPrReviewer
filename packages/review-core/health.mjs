// Persistent provider health map & passive subscription auto-wake state machine.
// Keeps routing decisions O(1) (1ms KV read) with zero cross-worker polling.

export const HEALTH_KV_KEY = 'review_health:v1';
// Transient failures (timeouts, 5xx, network) clear quickly; quota and auth problems do not.
export const DEFAULT_TRANSIENT_COOLDOWN_MS = 10 * 60 * 1000;
const TRANSIENT_REASONS = new Set(['provider_unavailable']);

// Each reviewer keeps its own health map. Workers in one Cloudflare account may share a
// KV namespace but use different provider keys, so one Worker's failed key must not mark
// the provider down for the others.
export function healthKvKey(env = {}) {
  const login = String(env?.REVIEWER_LOGIN || '').trim().toLowerCase();
  return login ? `${HEALTH_KV_KEY}:${login}` : HEALTH_KV_KEY;
}
export const SUBSCRIPTION_PROVIDERS = Object.freeze(['codex', 'claude']);
export const API_CHAIN_PROVIDERS = Object.freeze(['opencode', 'deepseek', 'gemini']);

export const DEFAULT_DEEPSEEK_COOLDOWN_MS = 6 * 60 * 60 * 1000;
export const DEFAULT_GEMINI_COOLDOWN_MS = 30 * 60 * 1000;
export const DEFAULT_GEMINI_BILLING_COOLDOWN_MS = 6 * 60 * 60 * 1000;
export const DEFAULT_OPENCODE_MIN_COOLDOWN_MS = 60 * 60 * 1000;
export const DEFAULT_SUBSCRIPTION_START_PROBE_SECONDS = 45;
export const DEFAULT_SUBSCRIPTION_COMPLETE_GRACE_SECONDS = 240;

const inMemoryHealth = new Map();

export function createHealthStore(env = {}) {
  const kv = env?.REVIEW_HEALTH_KV || null;
  if (kv && typeof kv.get === 'function' && typeof kv.put === 'function') {
    return {
      persistent: true,
      async read() {
        try {
          const raw = await kv.get(healthKvKey(env), 'json');
          return raw && typeof raw === 'object' ? raw : {};
        } catch {
          return {};
        }
      },
      async write(next) {
        try {
          await kv.put(healthKvKey(env), JSON.stringify(next));
          return true;
        } catch {
          return false;
        }
      },
    };
  }
  const bucketKey = String(env?.REVIEWER_LOGIN || 'default').trim().toLowerCase() || 'default';
  return {
    persistent: false,
    async read() {
      const existing = inMemoryHealth.get(bucketKey);
      return existing ? structuredClone(existing) : {};
    },
    async write(next) {
      inMemoryHealth.set(bucketKey, structuredClone(next));
      return true;
    },
  };
}

export function resetInMemoryHealthStore() {
  inMemoryHealth.clear();
}

export function nextUtcMidnightMs(nowMs = Date.now()) {
  const now = new Date(nowMs);
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 5, 0);
  if (next - nowMs < DEFAULT_OPENCODE_MIN_COOLDOWN_MS) {
    return nowMs + DEFAULT_OPENCODE_MIN_COOLDOWN_MS;
  }
  return next;
}

export function computeApiCooldownUntilMs(provider, reason = 'quota_exhausted', nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  const normalizedReason = String(reason || '').trim().toLowerCase();
  if (TRANSIENT_REASONS.has(normalizedReason)) {
    return nowMs + DEFAULT_TRANSIENT_COOLDOWN_MS;
  }
  if (key === 'opencode') {
    return nextUtcMidnightMs(nowMs);
  }
  if (key === 'deepseek') {
    return nowMs + DEFAULT_DEEPSEEK_COOLDOWN_MS;
  }
  if (key === 'gemini') {
    const isBilling = normalizedReason === 'quota_exhausted' || normalizedReason === 'auth_or_billing';
    return nowMs + (isBilling ? DEFAULT_GEMINI_BILLING_COOLDOWN_MS : DEFAULT_GEMINI_COOLDOWN_MS);
  }
  return nowMs + DEFAULT_DEEPSEEK_COOLDOWN_MS;
}

export function isApiProviderAvailable(healthMap = {}, provider = '', nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  const entry = healthMap?.[key];
  if (!entry || entry.state !== 'down') return true;
  const untilMs = Number(entry.untilMs || 0);
  return untilMs > 0 && untilMs <= nowMs;
}

export function activeSubscriptionProviders(healthMap = {}, enabled = SUBSCRIPTION_PROVIDERS) {
  return SUBSCRIPTION_PROVIDERS.filter(p => enabled.includes(p) && healthMap?.[p]?.state === 'active');
}

export async function markSubscriptionActive(store, provider, nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  if (!SUBSCRIPTION_PROVIDERS.includes(key) || !store) return false;
  const map = await store.read();
  if (map[key]?.state === 'active' && nowMs - Number(map[key]?.updatedAt || 0) < 60_000) {
    return false;
  }
  map[key] = { state: 'active', updatedAt: nowMs };
  return store.write(map);
}

export async function markSubscriptionDormant(store, provider, reason = 'no_start_signal', nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  if (!SUBSCRIPTION_PROVIDERS.includes(key) || !store) return false;
  const map = await store.read();
  map[key] = {
    state: 'dormant',
    reason: String(reason || 'no_start_signal').trim().toLowerCase(),
    updatedAt: nowMs,
  };
  return store.write(map);
}

export async function markApiProviderDown(store, provider, reason = 'quota_exhausted', { nowMs = Date.now(), untilMs } = {}) {
  const key = String(provider || '').trim().toLowerCase();
  if (!API_CHAIN_PROVIDERS.includes(key) || !store) return false;
  const map = await store.read();
  map[key] = {
    state: 'down',
    reason: String(reason || 'quota_exhausted').trim().toLowerCase(),
    updatedAt: nowMs,
    untilMs: Number.isFinite(untilMs) ? untilMs : computeApiCooldownUntilMs(key, reason, nowMs),
  };
  return store.write(map);
}

export async function markApiProviderUp(store, provider, meta = {}, nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  if (!API_CHAIN_PROVIDERS.includes(key) || !store) return false;
  const map = await store.read();
  map[key] = {
    state: 'up',
    updatedAt: nowMs,
    ...meta,
  };
  return store.write(map);
}

export async function expireStaleHealthEntries(store, nowMs = Date.now()) {
  if (!store) return { changed: false, expired: [] };
  const map = await store.read();
  const expired = [];
  for (const key of API_CHAIN_PROVIDERS) {
    const entry = map[key];
    if (entry?.state === 'down' && Number(entry.untilMs || 0) > 0 && Number(entry.untilMs) <= nowMs) {
      map[key] = { state: 'half_open', updatedAt: nowMs, previousReason: entry.reason || null };
      expired.push(key);
    }
  }
  if (!expired.length) return { changed: false, expired: [] };
  await store.write(map);
  return { changed: true, expired };
}

export function classifySubscriptionWebhookSender(login = '') {
  const normalized = String(login || '').trim().toLowerCase();
  if (!normalized) return null;
  if (normalized === 'chatgpt-codex-connector[bot]' || normalized === 'chatgpt-codex-connector') return 'codex';
  if (normalized === 'claude[bot]' || normalized === 'claude') return 'claude';
  return null;
}

const SUBSCRIPTION_QUOTA_PATTERNS = [
  /\b(?:usage|spending|billing|monthly|daily|weekly)\s+limit\s+(?:reached|exceeded|hit)\b/i,
  /\bquota\s+(?:exceeded|exhausted|reached)\b/i,
  /\bout\s+of\s+(?:credits|quota|usage)\b/i,
  /\binsufficient\s+(?:balance|credits|quota|funds)\b/i,
  /\b(?:upgrade\s+your\s+plan|subscription\s+required|active\s+subscription\s+required)\b/i,
  /\b(?:claude|codex)\s+(?:cannot\s+review|failed\s+to\s+run|rate\s+limit\s+exceeded)\b/i,
];

export function isSubscriptionQuotaOrErrorComment(body = '', login = '') {
  const text = String(body || '');
  const sub = classifySubscriptionWebhookSender(login);
  if (!sub || !text.trim()) return false;
  // Never misclassify a real structured review receipt as a quota error.
  if (
    text.includes('ai-review-receipt:v1')
    || text.includes('codex-review-receipt:v1')
    || /####\s+Findings/i.test(text)
  ) {
    return false;
  }
  return SUBSCRIPTION_QUOTA_PATTERNS.some(re => re.test(text));
}

export function hasSubscriptionStartSignal({ comments = [], checkRuns = [], headSha = '', providers = [], sinceMs = 0 }) {
  const allowed = new Set((providers || []).map(p => String(p || '').trim().toLowerCase()));
  if (!allowed.size) return { started: false, completed: false, quotaError: false, providers: [] };

  const targetSha = String(headSha || '').trim().toLowerCase();
  const startedProviders = new Set();
  const completedProviders = new Set();

  for (const comment of Array.isArray(comments) ? comments : []) {
    const sub = classifySubscriptionWebhookSender(comment?.user?.login || '');
    if (!sub || !allowed.has(sub)) continue;
    const body = String(comment?.body || '');
    const createdMs = comment?.created_at ? Date.parse(comment.created_at) : NaN;
    const isRecent = sinceMs > 0 && Number.isFinite(createdMs) && createdMs >= sinceMs;
    const mentionsHead = Boolean(targetSha) && (
      body.toLowerCase().includes(targetSha.slice(0, 10))
      || body.toLowerCase().includes(targetSha)
    );
    // Ignore stale comments from earlier commits unless they match current head or occurred after sinceMs.
    if (targetSha && !mentionsHead && !isRecent) continue;
    if (isSubscriptionQuotaOrErrorComment(body, comment?.user?.login || '')) {
      return { started: false, completed: false, quotaError: true, providers: [sub] };
    }
    if (body.includes('ai-review-receipt:v1') || body.includes('codex-review-receipt:v1')) {
      completedProviders.add(sub);
    } else if (body.includes('codex-review-state:v1') || /reviewing|working on|analyzing/i.test(body)) {
      startedProviders.add(sub);
    }
  }

  for (const run of Array.isArray(checkRuns) ? checkRuns : []) {
    const name = String(run?.name || '').trim().toLowerCase();
    const appSlug = String(run?.app?.slug || '').trim().toLowerCase();
    const sub = (name.includes('claude') || appSlug.includes('claude'))
      ? 'claude'
      : (name.includes('codex') || appSlug.includes('codex'))
        ? 'codex'
        : null;
    if (!sub || !allowed.has(sub)) continue;
    const status = String(run?.status || '').trim().toLowerCase();
    const conclusion = String(run?.conclusion || '').trim().toLowerCase();
    if (status === 'queued' || status === 'in_progress') {
      startedProviders.add(sub);
    } else if (status === 'completed' && ['failure', 'timed_out', 'cancelled'].includes(conclusion)) {
      return { started: false, completed: false, quotaError: true, providers: [sub] };
    }
  }

  return {
    started: startedProviders.size > 0 || completedProviders.size > 0,
    completed: completedProviders.size > 0,
    quotaError: false,
    providers: [...new Set([...startedProviders, ...completedProviders])],
  };
}

export async function probeDeepSeekBalance({ apiKey, baseUrl = '' } = {}, fetchImpl = fetch) {
  const key = String(apiKey || '').trim();
  if (!key) return { checked: false, reason: 'missing_key' };
  const rawBase = String(baseUrl || '').trim();
  let balanceUrl = 'https://api.deepseek.com/user/balance';
  if (rawBase) {
    try {
      const parsed = new URL(rawBase);
      if (parsed.protocol !== 'https:' || parsed.hostname !== 'api.deepseek.com') {
        return { checked: false, reason: 'custom_base_url_skipped' };
      }
      balanceUrl = `${parsed.origin}/user/balance`;
    } catch {
      return { checked: false, reason: 'invalid_base_url' };
    }
  }
  try {
    const res = await fetchImpl(balanceUrl, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${key}`,
      },
    });
    if (!res.ok) {
      return { checked: false, reason: `http_${res.status}` };
    }
    const data = await res.json();
    const available = data?.is_available === true;
    const firstInfo = Array.isArray(data?.balance_infos) ? data.balance_infos[0] : null;
    const totalBalance = firstInfo?.total_balance != null ? String(firstInfo.total_balance) : null;
    const currency = firstInfo?.currency ? String(firstInfo.currency) : null;
    return {
      checked: true,
      available,
      totalBalance,
      currency,
    };
  } catch {
    return { checked: false, reason: 'network_error' };
  }
}

export function parsePositiveIntSeconds(value, fallback) {
  if (value == null || String(value).trim() === '') return fallback;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.trunc(n);
}
