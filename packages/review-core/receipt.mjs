// Standard PrGovernance ai-review-receipt:v1 formatter.

import { computeFindingId } from './policy.mjs';

const SEVERITY_RANK = { critical: 0, p0: 0, high: 1, p1: 1, medium: 2, p2: 2, low: 3, p3: 3 };
const SEVERITY_LABEL = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function computeMaxSeverity(findings = []) {
  let worst = null;
  for (const f of Array.isArray(findings) ? findings : []) {
    const key = String(f?.severity || 'medium').trim().toLowerCase();
    const rank = Object.hasOwn(SEVERITY_RANK, key) ? SEVERITY_RANK[key] : 1;
    if (worst === null || rank < worst) worst = rank;
  }
  return worst === null ? null : SEVERITY_LABEL[worst];
}

export function formatReceiptComment({
  headSha,
  publicRepo = false,
  provider = 'deepseek',
  model = 'deepseek-flash',
  verdict,
  truncated = false,
  batchResults = [],
  batchCount = 0,
  fallbackRole = false,
  dismissedFindings = [],
  dismissal = null,
  skippedAssets = [],
}) {
  const effectiveDismissed = (Array.isArray(dismissedFindings) && dismissedFindings.length)
    ? dismissedFindings
    : (Array.isArray(verdict?.dismissed_findings) ? verdict.dismissed_findings : []);
  const assetNames = (Array.isArray(skippedAssets) ? skippedAssets : [])
    .map(item => (typeof item === 'string' ? item : item?.filename))
    .filter(Boolean);
  const maxSeverity = computeMaxSeverity(verdict?.findings);
  if (batchCount !== batchResults.length) throw new Error('Missing review batch');
  // One entry per executed batch, never one per model or an inferred reviewer identity.
  // Dismissals, incremental-only updates and carry-forward receipts supply no fresh batches.
  const batches = batchResults.map(result => ({
    model: publicRepo && result.model?.trim() ? 'withheld' : result.model,
    coverage: truncated ? 'partial' : 'complete',
    fallback: fallbackRole || result.fallback !== false,
    unresolved_findings: result.verdict.unresolved_findings,
  }));
  const receipt = {
    review: {
      provider: publicRepo ? 'central' : provider,
      model: publicRepo ? 'withheld' : model,
      commit_sha: headSha,
      status: 'completed',
      coverage: truncated ? 'partial' : 'complete',
      unresolved_findings: verdict.unresolved_findings,
      ...(batchCount ? { batch_count: batchCount, batches } : {}),
      ...(maxSeverity ? { max_severity: maxSeverity } : {}),
      ...(dismissal?.by ? { dismissed_by: dismissal.by } : {}),
      ...(dismissal?.reason ? { dismissed_reason: dismissal.reason } : {}),
      ...(Number.isSafeInteger(dismissal?.comment_id) ? { dismissed_comment_id: dismissal.comment_id } : {}),
      ...(effectiveDismissed.length
        ? {
            dismissed_findings: effectiveDismissed.slice(0, 20).map(f => ({
              id: f.id || computeFindingId(f),
              severity: String(f.severity || 'medium').toLowerCase(),
              ...(f.file ? { file: f.file } : {}),
              ...(f.reason ? { reason: f.reason } : {}),
              ...(f.by ? { by: f.by } : {}),
            })),
          }
        : {}),
      ...(assetNames.length ? { skipped_assets: assetNames.slice(0, 50) } : {}),
    },
  };
  const lines = [
    `<!-- ai-review-receipt:v1 ${JSON.stringify(receipt)} -->`,
    publicRepo ? '### AI Code Review' : `### AI Code Review (${provider} / \`${model}\`)`,
    '',
    verdict.summary,
    '',
    `**Reviewed commit:** \`${headSha.slice(0, 10)}\` · **Coverage:** ${receipt.review.coverage} · **Unresolved findings:** ${verdict.unresolved_findings}`,
  ];
  if (assetNames.length) {
    const shown = assetNames.slice(0, 20).map(name => `\`${name}\``).join(', ');
    const more = assetNames.length > 20 ? ` (+${assetNames.length - 20} more)` : '';
    lines.push('', `**Checked & skipped static assets:** ${shown}${more}`);
  }
  if (verdict.findings.length) {
    lines.push('', '#### Findings');
    for (const f of verdict.findings.slice(0, 20)) {
      const sev = String(f.severity || 'medium').toUpperCase();
      const file = f.file ? `\`${f.file}\`` : 'general';
      const id = f.id || computeFindingId(f);
      lines.push(`- **[${sev}]** ${file} (\`${id}\`): ${f.message}`);
    }
  }
  if (effectiveDismissed.length) {
    lines.push('', '#### Dismissed False Positives');
    if (dismissal?.by || dismissal?.reason) {
      lines.push(`> Verified by \`@${dismissal.by || 'owner'}\`: ${dismissal.reason || ''}`);
    }
    for (const f of effectiveDismissed.slice(0, 20)) {
      const sev = String(f.severity || 'medium').toUpperCase();
      const file = f.file ? `\`${f.file}\`` : 'general';
      const id = f.id || computeFindingId(f);
      const reasonSuffix = f.reason ? ` — ${f.reason}` : '';
      lines.push(`- ~~[${sev}] ${file} (\`${id}\`): ${f.message || 'dismissed'}${reasonSuffix}~~`);
    }
  }
  return lines.join('\n');
}

// Public status markers are readable through the GitHub API as well as the UI.
function publicUnavailable(status, headSha) {
  const payload = { status, commit_sha: headSha, provider: 'central', reason: 'unavailable' };
  return [
    '<!-- ai-review-status:v1 ' + JSON.stringify(payload) + ' -->',
    'AI review is pending for this commit. Required checks remain in effect.',
  ].join('\n');
}

export function formatPrimaryUnavailableComment({
  publicRepo = false,
  headSha,
  provider = 'opencode',
  reason = 'quota_exhausted',
}) {
  if (publicRepo) return publicUnavailable('primary_unavailable', headSha);
  const normalizedProvider = String(provider || 'opencode').trim().toLowerCase() || 'opencode';
  const normalizedReason = String(reason || 'provider_unavailable').trim().toLowerCase() || 'provider_unavailable';
  const payload = {
    status: 'primary_unavailable',
    provider: normalizedProvider,
    commit_sha: String(headSha || '').trim(),
    reason: normalizedReason,
  };
  return [
    `<!-- ai-review-status:v1 ${JSON.stringify(payload)} -->`,
    `\`primary=${normalizedProvider}(${normalizedReason}) -> fallback=ready\``,
  ].join('\n');
}

// Name every provider the chain tried and why it was not used, so a blocked review
// says which provider needs attention instead of only the worker's primary.
export function describeProviderAttempt(attempt = {}) {
  const provider = String(attempt.provider || 'unknown').trim().toLowerCase() || 'unknown';
  const reason = String(attempt.reason || attempt.status || 'unknown').trim().toLowerCase() || 'unknown';
  if (attempt.status === 'skipped_down') {
    const until = Number(attempt.untilMs) > 0 ? ` until ${new Date(Number(attempt.untilMs)).toISOString().slice(0, 16)}Z` : '';
    return `${provider}: skipped, marked down${until} after ${reason}`;
  }
  const http = Number.isInteger(attempt.httpStatus) ? ` (HTTP ${attempt.httpStatus})` : '';
  return `${provider}: ${reason}${http}`;
}

export function formatFallbackUnavailableComment({
  publicRepo = false,
  headSha,
  provider = 'deepseek',
  reason = 'quota_exhausted',
  attempts = [],
}) {
  if (publicRepo) return publicUnavailable('fallback_unavailable', headSha);
  const normalizedProvider = String(provider || 'deepseek').trim().toLowerCase() || 'deepseek';
  const normalizedReason = String(reason || 'provider_unavailable').trim().toLowerCase() || 'provider_unavailable';
  const tried = Array.isArray(attempts) ? attempts.filter(a => a && a.provider && a.status !== 'ok') : [];
  const payload = {
    status: 'fallback_unavailable',
    provider: normalizedProvider,
    commit_sha: String(headSha || '').trim(),
    reason: normalizedReason,
    ...(tried.length ? {
      attempts: tried.map(a => ({
        provider: String(a.provider).toLowerCase(),
        status: a.status,
        reason: a.reason || null,
        ...(Number.isInteger(a.httpStatus) ? { http_status: a.httpStatus } : {}),
        ...(Number(a.untilMs) > 0 ? { until: new Date(Number(a.untilMs)).toISOString() } : {}),
      })),
    } : {}),
  };
  const lines = [`<!-- ai-review-status:v1 ${JSON.stringify(payload)} -->`];
  if (tried.length) {
    lines.push(`\`fallback=${normalizedProvider}(${normalizedReason})\` — AI review blocked: no configured provider could review this commit.`);
    for (const attempt of tried) lines.push(`- ${describeProviderAttempt(attempt)}`);
    lines.push('A provider marked down is retried after its cooldown; DeepSeek is re-enabled by the 15-minute balance check once its balance is available. Push a new commit to review again.');
  } else {
    lines.push(`\`fallback=${normalizedProvider}(${normalizedReason})\` — AI review blocked; check the configured review services.`);
  }
  return lines.join('\n');
}

export function buildDeterministicNonCodeResult({
  provider = 'deepseek',
  assetFindings = [],
  skippedAssets = [],
  skippedFiles = [],
} = {}) {
  const hasAssets = assetFindings.length > 0 || skippedAssets.length > 0;
  return {
    verdict: {
      summary: assetFindings.length
        ? `Deterministic static asset check flagged ${assetFindings.length} issue(s).`
        : skippedAssets.length
          ? `Deterministic static asset checks passed for ${skippedAssets.length} file(s); no code diff to review.`
          : `Deterministic non-code check passed for ${skippedFiles.length} skipped lockfile/generated file(s); no code diff to review.`,
      unresolved_findings: assetFindings.length > 0,
      findings: assetFindings.length ? [...assetFindings] : [],
    },
    provider,
    model: hasAssets ? 'deterministic-asset-check' : 'deterministic-non-code-check',
  };
}

export function buildCarryForwardResult({
  provider = 'opencode',
  fromHeadSha = '',
  baseFilesCount = 0,
} = {}) {
  const shortSha = String(fromHeadSha || '').slice(0, 10);
  return {
    verdict: {
      summary: `Carried forward clean AI review from \`${shortSha}\`: clean merge with base changed only ${baseFilesCount} unrelated file(s) and introduced zero PR diff changes.`,
      unresolved_findings: false,
      findings: [],
    },
    provider,
    model: 'carry-forward',
  };
}
