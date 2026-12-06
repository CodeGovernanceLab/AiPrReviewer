// Standard PrGovernance ai-review-receipt:v1 formatter.

export function formatReceiptComment({
  headSha,
  provider = 'deepseek',
  model = 'deepseek-flash',
  verdict,
  truncated = false,
  dismissedFindings = [],
  dismissal = null,
}) {
  const receipt = {
    review: {
      provider,
      model,
      commit_sha: headSha,
      status: 'completed',
      coverage: truncated ? 'partial' : 'complete',
      unresolved_findings: verdict.unresolved_findings,
      ...(dismissal?.by ? { dismissed_by: dismissal.by } : {}),
      ...(dismissal?.reason ? { dismissed_reason: dismissal.reason } : {}),
      ...(Number.isSafeInteger(dismissal?.comment_id) ? { dismissed_comment_id: dismissal.comment_id } : {}),
    },
  };
  const lines = [
    `<!-- ai-review-receipt:v1 ${JSON.stringify(receipt)} -->`,
    `### AI Code Review (${provider} / \`${model}\`)`,
    '',
    verdict.summary,
    '',
    `**Reviewed commit:** \`${headSha.slice(0, 10)}\` · **Coverage:** ${receipt.review.coverage} · **Unresolved findings:** ${verdict.unresolved_findings}`,
  ];
  if (verdict.findings.length) {
    lines.push('', '#### Findings');
    for (const f of verdict.findings.slice(0, 20)) {
      const sev = String(f.severity || 'medium').toUpperCase();
      const file = f.file ? `\`${f.file}\`` : 'general';
      lines.push(`- **[${sev}]** ${file}: ${f.message}`);
    }
  }
  if (Array.isArray(dismissedFindings) && dismissedFindings.length) {
    lines.push('', '#### Dismissed False Positives');
    if (dismissal?.by || dismissal?.reason) {
      lines.push(`> Verified by \`@${dismissal.by || 'owner'}\`: ${dismissal.reason || ''}`);
    }
    for (const f of dismissedFindings.slice(0, 20)) {
      const sev = String(f.severity || 'medium').toUpperCase();
      const file = f.file ? `\`${f.file}\`` : 'general';
      lines.push(`- ~~[${sev}] ${file}: ${f.message}~~`);
    }
  }
  return lines.join('\n');
}

export function formatPrimaryUnavailableComment({
  headSha,
  provider = 'opencode',
  reason = 'quota_exhausted',
}) {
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
