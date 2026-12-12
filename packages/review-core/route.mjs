// Explicit reviewer routing. Subscription reviewers (Codex and Claude) are
// opt-in only: unset or false keeps them off, and the old "auto" probe mode is
// rejected. API reviewers are a deterministic primary/fallback chain.

const ON = new Set(['1', 'true', 'yes', 'on']);
const OFF = new Set(['0', 'false', 'no', 'off']);

export const INDEPENDENT_REVIEW_COUNT = 2;
export const DEFAULT_FALLBACK_GRACE_MINUTES = 10;
export const DEFAULT_SYNC_DEBOUNCE_SECONDS = 120;
export const DEFAULT_PRIMARY_CIRCUIT_COOLDOWN_MINUTES = 360;

export function flagEnabled(value, fallback = false) {
  if (value == null) return fallback;
  const text = String(value).trim().toLowerCase();
  if (!text) return fallback;
  if (ON.has(text)) return true;
  if (OFF.has(text)) return false;
  if (text === 'auto') {
    throw new Error('Invalid review subscription flag "auto": set the flag explicitly to true or false');
  }
  throw new Error(`Invalid review subscription flag: ${value}`);
}

// Kept for callers that still speak in flag modes; modes are now plain booleans.
export function flagMode(value, fallback = false) {
  return flagEnabled(value, fallback);
}

export function flagsFromEnv(env = {}) {
  const codexEnabled = flagEnabled(env.CODEX_REVIEW_ENABLED, false);
  const claudeEnabled = flagEnabled(env.CLAUDE_REVIEW_ENABLED, false);
  return {
    codexMode: codexEnabled,
    claudeMode: claudeEnabled,
    codexEnabled,
    claudeEnabled,
  };
}

export function enabledSubscriptionProviders(flags = {}) {
  const providers = [];
  if (flags.codexEnabled === true) providers.push('codex');
  if (flags.claudeEnabled === true) providers.push('claude');
  return providers;
}

export function selectAdaptiveRoute({ codexEnabled, claudeEnabled, codexMode, claudeMode } = {}) {
  const codex = codexMode === undefined
    ? flagEnabled(codexEnabled, false)
    : flagEnabled(codexMode, false);
  const claude = claudeMode === undefined
    ? flagEnabled(claudeEnabled, false)
    : flagEnabled(claudeMode, false);
  const providers = [];
  if (codex) providers.push('codex');
  if (claude) providers.push('claude');
  return providers.length
    ? { kind: 'subscription', providers }
    : { kind: 'none', providers: [] };
}

export function selectReviewRoute({ codexEnabled, claudeEnabled } = {}) {
  return selectAdaptiveRoute({ codexEnabled, claudeEnabled });
}

export function normalizeApiReviewerRole(role = 'primary') {
  const value = String(role || 'primary').trim().toLowerCase() || 'primary';
  if (value === 'primary' || value === 'fallback' || value === 'secondary') return value;
  throw new Error(`Invalid API reviewer role: ${role}`);
}

export function parseGraceMinutes(value, fallback = DEFAULT_FALLBACK_GRACE_MINUTES) {
  if (value == null || String(value).trim() === '') return fallback;
  const minutes = Number(value);
  if (!Number.isFinite(minutes) || minutes < 0) {
    throw new Error(`Invalid fallback grace minutes: ${value}`);
  }
  return minutes;
}

export function fallbackGraceMinutesFromEnv(env = {}, fallback = DEFAULT_FALLBACK_GRACE_MINUTES) {
  return parseGraceMinutes(env.FALLBACK_GRACE_MINUTES, fallback);
}

export function parseSyncDebounceSeconds(value, fallback = DEFAULT_SYNC_DEBOUNCE_SECONDS) {
  if (value == null || String(value).trim() === '') return fallback;
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds < 0) {
    throw new Error(`Invalid sync debounce seconds: ${value}`);
  }
  return Math.trunc(seconds);
}

export function syncDebounceSecondsFromEnv(env = {}, fallback = DEFAULT_SYNC_DEBOUNCE_SECONDS) {
  return parseSyncDebounceSeconds(env.SYNC_DEBOUNCE_SECONDS, fallback);
}

export function primaryCircuitCooldownMinutesFromEnv(
  env = {},
  fallback = DEFAULT_PRIMARY_CIRCUIT_COOLDOWN_MINUTES
) {
  return parseGraceMinutes(env.PRIMARY_CIRCUIT_COOLDOWN_MINUTES, fallback);
}

function normalizeProviders(existingProviders) {
  return new Set(
    (Array.isArray(existingProviders) ? existingProviders : [])
      .map(value => String(value || '').trim().toLowerCase())
      .filter(Boolean)
  );
}

export function planApiReviewer({
  provider,
  existingProviders = [],
  reviewerLogin,
  existingReviewers,
  attemptedReviewers = [],
  requiredProviders = 1,
  role = 'primary',
  forceProvider = false,
  graceMinutes = DEFAULT_FALLBACK_GRACE_MINUTES,
  waitedForFallback = false,
  stickyProvider = null,
  primaryUnavailable = false,
} = {}) {
  const current = String(provider || '').trim().toLowerCase();
  if (!current) throw new Error('Missing API review provider');
  const normalizedRole = normalizeApiReviewerRole(role);
  if (!Number.isSafeInteger(requiredProviders) || requiredProviders < 1) {
    throw new Error('Invalid required provider count');
  }

  // The adapters have no authoritative R0/T0 verdict. Never infer one from
  // filenames, a PR title, or a dependency bot. Model routing is independent.
  const byLogin = existingReviewers !== undefined;
  if (byLogin) requiredProviders = Math.max(INDEPENDENT_REVIEW_COUNT, requiredProviders);
  const existing = normalizeProviders(byLogin ? existingReviewers : existingProviders);
  const own = byLogin ? String(reviewerLogin || '').trim().toLowerCase() : current;
  if (!own) throw new Error('Missing reviewer login');
  if (existing.has(own) || (byLogin && normalizeProviders(attemptedReviewers).has(own))) {
    return { run: false, waitMinutes: 0, role: normalizedRole, reason: 'own_receipt' };
  }
  if (forceProvider) {
    return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'forced' };
  }
  if (existing.size >= requiredProviders) {
    return { run: false, waitMinutes: 0, role: normalizedRole, reason: 'quorum_satisfied' };
  }

  const sticky = String(stickyProvider || '').trim().toLowerCase();
  if (requiredProviders < 2 && existing.size === 0 && sticky) {
    if (current === sticky) {
      return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'sticky_provider' };
    }
    if (primaryUnavailable && normalizedRole === 'fallback') {
      return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_primary_unavailable' };
    }
    if (waitedForFallback) {
      return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_sticky_grace' };
    }
    const waitMinutes = parseGraceMinutes(graceMinutes);
    if (waitMinutes > 0) {
      return { run: false, waitMinutes, role: normalizedRole, reason: 'waiting_for_sticky_provider' };
    }
    return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_sticky_grace' };
  }

  if (normalizedRole === 'fallback' && (requiredProviders < 2 || existing.size === 0)) {
    if (primaryUnavailable) {
      return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_primary_unavailable' };
    }
    if (waitedForFallback) {
      return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_grace' };
    }
    const waitMinutes = parseGraceMinutes(graceMinutes);
    if (waitMinutes > 0) {
      return { run: false, waitMinutes, role: normalizedRole, reason: 'fallback_waiting_for_primary' };
    }
    return { run: true, waitMinutes: 0, role: normalizedRole, reason: 'fallback_after_grace' };
  }

  if (normalizedRole === 'secondary' && requiredProviders < 2) {
    return { run: false, waitMinutes: 0, role: normalizedRole, reason: 'secondary_not_required' };
  }

  return {
    run: true,
    waitMinutes: 0,
    role: normalizedRole,
    reason: requiredProviders >= 2 ? 'two_providers_required' : 'primary',
  };
}

export function shouldWaitForFallback(options = {}) {
  return planApiReviewer(options).waitMinutes > 0;
}

export function shouldRunApiReviewer(options = {}) {
  return planApiReviewer(options).run;
}
