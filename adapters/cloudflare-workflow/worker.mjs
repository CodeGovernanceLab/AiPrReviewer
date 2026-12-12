// Cloudflare Worker + Cloudflare Workflows adapter for AiPrReviewer.
// Uses Workflow steps so network I/O (provider API) consumes 0ms CPU and is not
// limited by Workers Free 30s waitUntil wall-clock timeout.

import { quotaPause, resumeReview, matchesTarget } from './recovery.mjs';
import { WorkflowEntrypoint } from 'cloudflare:workers';
import { NonRetryableError } from 'cloudflare:workflows';
import { verifyWebhookSignature, createAppJwt } from '../../packages/review-core/crypto.mjs';
import { getInstallationToken, fetchPrHead, fetchPrCheckRuns, fetchPrContext, fetchRepoFile, postPrComment, postPrCommentIfHeadCurrent } from '../../packages/review-core/github.mjs';
import {
  collectTrustedReviewProviders,
  collectBatchReviewers,
  reviewerProvidersFromEnv,
  extractReferencedPaths,
  buildReviewBatches,
  shouldSkipPrState,
  planPullRequestWebhook,
  findPreviousReview,
  trustedReviewerLogins,
  fetchCompareDiff,
  selectIncrementalReview,
  selectFilesForIncrementalReview,
  evaluateBaseMergeCarryForward,
  fetchBaseMergeEvidence,
  prFileStatusListFromFiles,
  parseDismissCommand,
  parseAuthorDismissRequests,
  ownerLoginsFromEnv,
  builderLoginsFromEnv,
  isAuthorizedDismissOwner,
  isAuthorizedAuthorOrOwner,
  collectAuthorDismissRequests,
  collectAuthorDiscussionComments,
  findLatestReceiptForHead,
  applyDismissToReceipt,
  reconcileModelDismissals,
  computeFindingId,
  isSvgPath,
  canAuthorizeDismissBatch,
  maxStaticAssetBytesFromEnv,
  hasPrimaryUnavailableForHead,
  hasFallbackUnavailableForHead,
} from '../../packages/review-core/policy.mjs';
import {
  buildReviewMessages,
  reviewPathsFromFiles,
  reviewScope,
  requiredProviderCountForReview,
  executeReviewWithFallback,
  hasOpenCodeCredentials,
  isUnifiedChainConfigured,
  isNonRetryableProviderError,
  classifyProviderFailureReason,
  isQuotaExhaustedError,
  mergeBatchVerdicts,
} from '../../packages/review-core/provider.mjs';
import {
  DEFAULT_SUBSCRIPTION_COMPLETE_GRACE_SECONDS,
  DEFAULT_SUBSCRIPTION_START_PROBE_SECONDS,
  activeSubscriptionProviders,
  classifySubscriptionWebhookSender,
  createHealthStore,
  hasSubscriptionStartSignal,
  isSubscriptionQuotaOrErrorComment,
  markSubscriptionActive,
  markSubscriptionDormant,
  parsePositiveIntSeconds,
} from '../../packages/review-core/health.mjs';
import { createResilientReviewer } from '../../packages/review-core/reviewer.mjs';
import {
  enabledSubscriptionProviders,
  INDEPENDENT_REVIEW_COUNT,
  fallbackGraceMinutesFromEnv,
  flagEnabled,
  flagsFromEnv,
  normalizeApiReviewerRole,
  planApiReviewer,
  primaryCircuitCooldownMinutesFromEnv,
  syncDebounceSecondsFromEnv,
} from '../../packages/review-core/route.mjs';
import { formatReceiptComment, formatPrimaryUnavailableComment, formatFallbackUnavailableComment, buildDeterministicNonCodeResult, buildCarryForwardResult } from '../../packages/review-core/receipt.mjs';

const primaryCircuitBreaker = new Map();

function getOpenCircuit(provider, nowMs = Date.now()) {
  const key = String(provider || '').trim().toLowerCase();
  const entry = primaryCircuitBreaker.get(key);
  if (!entry) return null;
  if (entry.untilMs <= nowMs) {
    primaryCircuitBreaker.delete(key);
    return null;
  }
  return entry;
}

function tripPrimaryCircuit(provider, reason, cooldownMinutes, nowMs = Date.now()) {
  if (!(cooldownMinutes > 0)) return;
  const key = String(provider || '').trim().toLowerCase();
  primaryCircuitBreaker.set(key, {
    untilMs: nowMs + cooldownMinutes * 60_000,
    reason,
  });
}

async function postPrimaryUnavailableOnce({ env, owner, repo, prNumber, installationId, headSha, provider, reason }) {
  try {
    const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
    const token = await getInstallationToken(jwt, installationId);
    const ctx = await fetchPrContext(owner, repo, prNumber, token);
    if (shouldSkipPrState(ctx.pr, { allowDraft: true }) || ctx.pr.head.sha !== headSha) {
      return false;
    }
    const ownLogin = String(env.REVIEWER_LOGIN || '').trim().toLowerCase();
    const selfProviders = ownLogin ? { [ownLogin]: [provider] } : {};
    if (hasPrimaryUnavailableForHead(ctx.comments, headSha, { reviewerProviders: selfProviders })) {
      return false;
    }
    const body = formatPrimaryUnavailableComment({ publicRepo: ctx.pr.base?.repo?.private !== true, headSha, provider, reason });
    await postPrComment(owner, repo, prNumber, body, token);
    return true;
  } catch {
    return false;
  }
}

async function postFallbackUnavailableOnce({ env, owner, repo, prNumber, installationId, headSha, provider, reason, attempts }) {
  try {
    const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
    const token = await getInstallationToken(jwt, installationId);
    const ctx = await fetchPrContext(owner, repo, prNumber, token);
    if (shouldSkipPrState(ctx.pr, { allowDraft: true }) || ctx.pr.head.sha !== headSha) {
      return false;
    }
    const ownLogin = String(env.REVIEWER_LOGIN || '').trim().toLowerCase();
    const selfProviders = ownLogin ? { [ownLogin]: [provider] } : {};
    if (hasFallbackUnavailableForHead(ctx.comments, headSha, { reviewerProviders: selfProviders })) {
      return false;
    }
    const body = formatFallbackUnavailableComment({ publicRepo: ctx.pr.base?.repo?.private !== true, headSha, provider, reason, attempts });
    await postPrComment(owner, repo, prNumber, body, token);
    return true;
  } catch {
    return false;
  }
}

async function checkReviewQuorum({
  env,
  recovery,
  owner,
  repo,
  prNumber,
  installationId,
  headSha,
  allowDraft,
  provider,
  providerRole,
  forceProvider,
  graceMinutes,
  waitedForFallback,
  enabledSubscriptions,
}) {
  const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
  const token = await getInstallationToken(jwt, installationId);
  const ctx = await fetchPrContext(owner, repo, prNumber, token);
  if (shouldSkipPrState(ctx.pr, { allowDraft })) return { skip: true, reason: 'closed_or_draft' };
  if (recovery && !matchesTarget(ctx.pr, recovery)) return { skip: true, reason: 'target_changed' };
  if (ctx.pr.head.sha !== headSha) return { skip: true, reason: 'stale_head' };

  const reviewerProviders = reviewerProvidersFromEnv(env);
  const trust = { reviewerProviders, enabledSubscriptionProviders: enabledSubscriptions };
  const existingProviders = collectTrustedReviewProviders(ctx.comments, headSha, trust);
  const dispatch = collectBatchReviewers(ctx.comments, headSha, trust);
  const requiredProviders = INDEPENDENT_REVIEW_COUNT;
  const previousReview = findPreviousReview(ctx.comments, {
    headSha,
    trustedLogins: trustedReviewerLogins({
      reviewerProviders,
      enabledSubscriptionProviders: enabledSubscriptions,
    }),
  });
  const primaryUnavailable = hasPrimaryUnavailableForHead(ctx.comments, headSha, {
    reviewerProviders,
  });
  const decision = planApiReviewer({
    provider,
    role: providerRole,
    reviewerLogin: env.REVIEWER_LOGIN,
    ...dispatch,
    requiredProviders,
    forceProvider,
    graceMinutes,
    waitedForFallback,
    stickyProvider: previousReview?.provider ?? null,
    primaryUnavailable,
  });
  if (!decision.run) {
    return {
      skip: true,
      reason: decision.reason,
      waitMinutes: decision.waitMinutes,
    };
  }

  const scope = reviewScope(ctx, requiredProviders);
  if (scope.canSkip && !forceProvider && flagEnabled(env.SKIP_LOW_RISK_BOT_PRS, false)) {
    return { skip: true, reason: 'low_risk_automated_pr' };
  }

  // Clean update-branch merge bringing in only unrelated base commits can carry
  // forward the previous clean receipt deterministically without re-running LLMs.
  if (!forceProvider && scope.canReuse && previousReview && previousReview.unresolvedFindings === false && previousReview.coverage === 'complete') {
    try {
      const evidence = await fetchBaseMergeEvidence({
        owner,
        repo,
        previousHeadSha: previousReview.headSha,
        headSha,
        baseSha: ctx.pr?.base?.sha || '',
        token,
      });
      if (evidence) {
        const cf = evaluateBaseMergeCarryForward({
          previousReview,
          headSha,
          headCommit: evidence.headCommit,
          baseSha: ctx.pr?.base?.sha || '',
          headCompare: evidence.headCompare,
          baseCompare: evidence.baseCompare,
          headDiff: evidence.headDiff,
          baseDiff: evidence.baseDiff,
          prFiles: ctx.files,
        });
        if (cf.carryForward) {
          return {
            skip: false,
            carryForward: {
              fromHeadSha: cf.fromHeadSha,
              baseFilesCount: cf.baseFilesCount,
            },
            pr: { publicRepo: ctx.pr.base?.repo?.private !== true, number: ctx.pr.number, title: ctx.pr.title, body: ctx.pr.body || '' },
            agentsMd: '',
            relatedFiles: [],
            batches: [],
            allReviewableFiles: [],
            fileStatusList: [],
            skippedFiles: [],
            skippedAssets: [],
            assetFindings: [],
            truncated: false,
            lightweight: true,
            previousReview: null,
            incrementalDiffText: '',
          };
        }
      }
    } catch {
      // Fail closed: fall back to normal review on any lookup error.
    }
  }

  // Re-review converges only on an ancestor previous head; rebases/force
  // pushes and compare failures fall back to a normal full review.
  let incremental = null;
  if (previousReview && scope.canReuse && !forceProvider) {
    try {
      const compare = await fetchCompareDiff({
        owner,
        repo,
        base: previousReview.headSha,
        head: headSha,
        token,
        onlyPaths: reviewPathsFromFiles(ctx.files),
      });
      incremental = selectIncrementalReview({ previousReview, compare, headSha });
    } catch {
      incremental = null;
    }
  }

  const allPrFiles = reviewPathsFromFiles(ctx.files);
  const fileStatusList = prFileStatusListFromFiles(ctx.files);
  const { files: rawFilesToReview } = selectFilesForIncrementalReview(ctx.files, incremental);
  const filesToReview = [];
  for (const file of rawFilesToReview) {
    if (isSvgPath(file?.filename) && file?.status !== 'removed' && typeof file?.content !== 'string') {
      const content = await fetchRepoFile(
        owner,
        repo,
        file.filename,
        headSha,
        token,
        fetch,
        { allowUnavailableContent: true }
      );
      filesToReview.push(content ? { ...file, content } : file);
    } else {
      filesToReview.push(file);
    }
  }
  const maxAssetBytes = maxStaticAssetBytesFromEnv(env);
  const {
    batches,
    allReviewableFiles,
    skippedFiles,
    skippedAssets,
    assetFindings,
    truncated,
  } = buildReviewBatches(filesToReview, { maxAssetBytes });
  if (!batches.length && !skippedAssets.length && !assetFindings.length && !skippedFiles.length) {
    return { skip: true, reason: 'empty_diff' };
  }
  const ownerLogins = ownerLoginsFromEnv(env);
  const builderLogins = builderLoginsFromEnv(env);
  const prAuthorLogin = ctx.pr?.user?.login || '';
  const sinceTimestamp = incremental?.previousReview?.updatedAt || previousReview?.updatedAt || null;
  const dismissRequests = collectAuthorDismissRequests(ctx.comments, {
    prAuthorLogin,
    ownerLogins,
    builderLogins,
    sinceTimestamp,
  });
  const authorReplies = collectAuthorDiscussionComments(ctx.comments, {
    prAuthorLogin,
    ownerLogins,
    builderLogins,
    sinceTimestamp,
  });
  const refPaths = (scope.lightweight || !batches.length) ? [] : extractReferencedPaths(filesToReview, 3);
  const relatedFiles = [];
  for (const relPath of refPaths) {
    const content = await fetchRepoFile(
      owner,
      repo,
      relPath,
      headSha,
      token,
      fetch,
      { allowUnavailableContent: true }
    );
    if (content) relatedFiles.push({ path: relPath, content });
  }
  return {
    skip: false,
    recoveryTarget: { draft: ctx.pr.draft, base: { ref: ctx.pr.base?.ref, repo: { id: ctx.pr.base?.repo?.id } } },
    pr: { publicRepo: ctx.pr.base?.repo?.private !== true, number: ctx.pr.number, title: ctx.pr.title, body: ctx.pr.body || '' },
    agentsMd: ctx.agentsMd || '',
    relatedFiles,
    batches,
    allReviewableFiles: allPrFiles.length ? allPrFiles : allReviewableFiles,
    fileStatusList,
    skippedFiles,
    skippedAssets,
    assetFindings,
    truncated,
    lightweight: scope.lightweight,
    previousReview: incremental?.previousReview || null,
    incrementalDiffText: incremental?.incrementalDiffText || '',
    dismissRequests,
    authorReplies,
    existingProviders,
    requiredProviders,
  };
}

async function handleOwnerDismiss({
  env,
  owner,
  repo,
  prNumber,
  installationId,
  headSha,
  commentId,
  provider,
}) {
  const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
  const token = await getInstallationToken(jwt, installationId);
  const ctx = await fetchPrContext(owner, repo, prNumber, token);
  if (shouldSkipPrState(ctx.pr, { allowDraft: true })) {
    return { status: 'skipped', reason: 'closed' };
  }
  if (ctx.pr.head.sha !== headSha) {
    return { status: 'skipped', reason: 'stale_head' };
  }
  const comment = (ctx.comments || []).find(c => c?.id === commentId);
  if (!comment) {
    return { status: 'skipped', reason: 'comment_not_found' };
  }
  const ownerLogins = ownerLoginsFromEnv(env);
  if (!isAuthorizedDismissOwner(comment, { ownerLogins })) {
    return { status: 'skipped', reason: 'unauthorized_dismiss' };
  }
  const cmd = parseDismissCommand(comment.body, {
    mentionHandle: env.REVIEW_MENTION_HANDLE || '@ai-reviewer review',
  });
  if (!cmd) {
    return { status: 'skipped', reason: 'invalid_dismiss_command' };
  }
  const latestReceipt = findLatestReceiptForHead(ctx.comments, headSha, {
    reviewerLogin: env.REVIEWER_LOGIN || '',
    provider,
  });
  const updated = applyDismissToReceipt(latestReceipt, {
    files: cmd.files,
    dismissedBy: comment.user.login,
    reason: cmd.reason,
    commentId: comment.id,
  });
  if (!updated.changed) {
    return { status: 'skipped', reason: updated.reason };
  }
  const body = formatReceiptComment({
    publicRepo: ctx.pr.base?.repo?.private !== true,
    headSha,
    provider: latestReceipt.provider,
    model: latestReceipt.model,
    verdict: updated.verdict,
    truncated: latestReceipt.coverage === 'partial',
    dismissedFindings: updated.dismissedFindings,
    dismissal: updated.dismissal,
  });
  await postPrComment(owner, repo, prNumber, body, token);
  return {
    status: 'dismissed',
    headSha,
    provider: latestReceipt.provider,
    dismissedCount: updated.dismissedFindings.length,
    unresolved: updated.verdict.unresolved_findings,
  };
}

async function handleVerifiedAuthorDismiss({
  env,
  owner,
  repo,
  prNumber,
  installationId,
  headSha,
  commentId,
  provider,
}) {
  const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
  const token = await getInstallationToken(jwt, installationId);
  const ctx = await fetchPrContext(owner, repo, prNumber, token);
  if (shouldSkipPrState(ctx.pr, { allowDraft: true })) {
    return { status: 'skipped', reason: 'closed' };
  }
  if (ctx.pr.head.sha !== headSha) {
    return { status: 'skipped', reason: 'stale_head' };
  }
  const comment = (ctx.comments || []).find(c => c?.id === commentId);
  if (!comment) {
    return { status: 'skipped', reason: 'comment_not_found' };
  }
  const ownerLogins = ownerLoginsFromEnv(env);
  const builderLogins = builderLoginsFromEnv(env);
  const auth = isAuthorizedAuthorOrOwner(comment, {
    prAuthorLogin: ctx.pr?.user?.login || '',
    ownerLogins,
    builderLogins,
  });
  if (!auth.authorized) {
    return { status: 'skipped', reason: 'unauthorized_dismiss' };
  }
  const parsedRequests = parseAuthorDismissRequests(comment.body);
  if (!parsedRequests.length) {
    return { status: 'skipped', reason: 'invalid_dismiss_command' };
  }
  const latestReceipt = findLatestReceiptForHead(ctx.comments, headSha, {
    reviewerLogin: env.REVIEWER_LOGIN || '',
    provider,
  });
  if (!latestReceipt) {
    return { status: 'skipped', reason: 'no_receipt_for_head' };
  }
  const requests = parsedRequests.map(req => ({
    ...req,
    by: comment.user?.login || 'author',
    isOwner: auth.isOwner,
    commentId: comment.id,
  }));
  const activeWithIds = (latestReceipt.findings || []).map(f => ({ ...f, id: computeFindingId(f) }));
  const requestedSet = new Set(requests.map(r => r.findingId.toLowerCase()));
  const matched = activeWithIds.filter(f => requestedSet.has(f.id.toLowerCase()));
  if (!matched.length) {
    return { status: 'skipped', reason: 'no_matching_findings' };
  }
  if (!canAuthorizeDismissBatch(matched, { isOwner: auth.isOwner })) {
    return { status: 'rejected', reason: 'high_requires_owner_or_code_fix' };
  }

  const maxAssetBytes = maxStaticAssetBytesFromEnv(env);
  const { batches, allReviewableFiles, skippedFiles, skippedAssets, truncated } = buildReviewBatches(ctx.files, { maxAssetBytes });
  const diffText = batches.map(b => b.diffText).join('\n').slice(0, 80000);
  const messages = buildReviewMessages({
    pr: { number: ctx.pr.number, title: ctx.pr.title, body: ctx.pr.body || '' },
    diffText,
    truncated,
    agentsMd: ctx.agentsMd || '',
    allFiles: allReviewableFiles,
    fileStatusList: prFileStatusListFromFiles(ctx.files),
    skippedFiles,
    previousReview: { headSha, findings: activeWithIds },
    dismissRequests: requests,
  });
  const result = await executeReviewWithFallback({
    env,
    messages,
    repo: `${owner}/${repo}`,
    prNumber,
    headSha,
    crossReview: false,
  });
  const reconciled = reconcileModelDismissals({
    receipt: latestReceipt,
    requests,
    modelVerdict: result.verdict,
    allowHighDismissal: auth.isOwner,
  });
  if (!reconciled.changed) {
    return { status: 'rejected', reason: reconciled.reason };
  }
  const body = formatReceiptComment({
    publicRepo: ctx.pr.base?.repo?.private !== true,
    headSha,
    provider: latestReceipt.provider,
    model: result.model || latestReceipt.model,
    verdict: reconciled.verdict,
    truncated: latestReceipt.coverage === 'partial',
    dismissedFindings: reconciled.dismissedFindings,
    dismissal: reconciled.dismissal,
    skippedAssets,
  });
  const postResult = await postPrCommentIfHeadCurrent({
    owner,
    repo,
    prNumber,
    expectedHeadSha: headSha,
    body,
    token,
    allowDraft: true,
  });
  if (!postResult.posted) {
    return { status: 'skipped', reason: postResult.reason };
  }
  return {
    status: 'dismissed',
    headSha,
    provider: latestReceipt.provider,
    dismissedCount: reconciled.dismissedFindings.length,
    unresolved: reconciled.verdict.unresolved_findings,
  };
}

export class PrReviewWorkflow extends WorkflowEntrypoint {
  async run(event, step) {
    const {
      owner,
      repo,
      prNumber,
      installationId,
      headSha,
      mode = 'review',
      commentId = null,
      eventAction = '',
      forceProvider = false,
      allowDraft = false,
    } = event.payload;
    const provider = String(this.env.AI_REVIEW_PROVIDER || 'deepseek').trim().toLowerCase();
    if (mode === 'dismiss') {
      return await step.do('handle-owner-dismiss', () => handleOwnerDismiss({
        env: this.env,
        owner,
        repo,
        prNumber,
        installationId,
        headSha,
        commentId,
        provider,
      }));
    }
    if (mode === 'verify_dismiss') {
      return await step.do('handle-verified-author-dismiss', () => handleVerifiedAuthorDismiss({
        env: this.env,
        owner,
        repo,
        prNumber,
        installationId,
        headSha,
        commentId,
        provider,
      }));
    }
    const unifiedMode = isUnifiedChainConfigured(this.env);
    const effectiveRole = (unifiedMode && hasOpenCodeCredentials(this.env))
      ? 'primary'
      : normalizeApiReviewerRole(this.env.AI_REVIEW_PROVIDER_ROLE || 'primary');
    const providerRole = effectiveRole;
    const graceMinutes = fallbackGraceMinutesFromEnv(this.env);
    const cooldownMinutes = primaryCircuitCooldownMinutesFromEnv(this.env);
    if (!unifiedMode && providerRole === 'primary' && !forceProvider) {
      const openCircuit = getOpenCircuit(provider);
      if (openCircuit) {
        await step.do('signal-primary-circuit-open', () => postPrimaryUnavailableOnce({
          env: this.env,
          owner,
          repo,
          prNumber,
          installationId,
          headSha,
          provider,
          reason: openCircuit.reason,
        }));
        return {
          status: 'circuit_open',
          provider,
          reason: openCircuit.reason,
          headSha,
        };
      }
    }
    const syncDebounceSeconds = syncDebounceSecondsFromEnv(this.env);
    const enabledSubscriptions = enabledSubscriptionProviders(flagsFromEnv(this.env));
    if (
      eventAction === 'synchronize'
      && !forceProvider
      && (unifiedMode || providerRole !== 'fallback')
      && syncDebounceSeconds > 0
    ) {
      await step.sleep('debounce-synchronize', `${syncDebounceSeconds} seconds`);
    }

    // Adaptive subscription yield: 0s wait when dormant; 45s start-signal probe only when active.
    if (unifiedMode && !forceProvider && enabledSubscriptions.length) {
      const subProbe = await step.do('check-active-subscriptions', async () => {
        const store = createHealthStore(this.env);
        const map = await store.read();
        return { activeSubs: activeSubscriptionProviders(map, enabledSubscriptions), startedAtMs: Date.now() };
      });
      const activeSubs = subProbe.activeSubs;
      const sinceMs = subProbe.startedAtMs;
      if (activeSubs.length > 0) {
        const startProbeSeconds = parsePositiveIntSeconds(
          this.env.SUBSCRIPTION_START_PROBE_SECONDS,
          DEFAULT_SUBSCRIPTION_START_PROBE_SECONDS
        );
        if (startProbeSeconds > 0) {
          await step.sleep('probe-subscription-start', `${startProbeSeconds} seconds`);
        }
        const startSignal = await step.do('evaluate-subscription-start', async () => {
          const jwt = await createAppJwt(this.env.GITHUB_APP_ID, this.env.GITHUB_APP_PRIVATE_KEY);
          const token = await getInstallationToken(jwt, installationId);
          const [ctx, checkRuns] = await Promise.all([
            fetchPrContext(owner, repo, prNumber, token),
            fetchPrCheckRuns(owner, repo, headSha, token).catch(err => {
              console.warn(`[ai-pr-reviewer] fetchPrCheckRuns failed (${err?.status || err?.message || 'unknown'})`);
              return [];
            }),
          ]);
          const signal = hasSubscriptionStartSignal({
            comments: ctx.comments,
            checkRuns,
            headSha,
            providers: activeSubs,
            sinceMs,
          });
          if (signal.quotaError || !signal.started) {
            const store = createHealthStore(this.env);
            const reason = signal.quotaError ? 'quota_exhausted' : 'no_start_signal';
            for (const sub of activeSubs) {
              await markSubscriptionDormant(store, sub, reason);
            }
          }
          return signal;
        });
        // A subscription signal is not proof of two independent reviews.
        // Check actual batch receipts below, including after a grace wait.
        if (!startSignal.completed && startSignal.started && !startSignal.quotaError) {
          const completeGraceSeconds = parsePositiveIntSeconds(
            this.env.SUBSCRIPTION_COMPLETE_GRACE_SECONDS,
            DEFAULT_SUBSCRIPTION_COMPLETE_GRACE_SECONDS
          );
          if (completeGraceSeconds > 0) {
            await step.sleep('wait-subscription-complete', `${completeGraceSeconds} seconds`);
          }
        }
      }
    }
    const contextFor = waitedForFallback => ({
      recovery: event.payload.recovery,
      env: this.env,
      owner,
      repo,
      prNumber,
      installationId,
      headSha,
      allowDraft,
      provider,
      providerRole,
      forceProvider,
      graceMinutes,
      waitedForFallback,
      enabledSubscriptions,
    });

    let reviewContext = await step.do(
      'check-review-quorum',
      () => checkReviewQuorum(contextFor(false))
    );
    if (reviewContext.skip && reviewContext.waitMinutes > 0) {
      // Short initial probe catches fast-failing primary signals without waiting the full grace window.
      await step.sleep('wait-fallback-probe', '30 seconds');
      reviewContext = await step.do(
        'probe-review-quorum',
        () => checkReviewQuorum(contextFor(false))
      );
      if (reviewContext.skip && reviewContext.waitMinutes > 0) {
        const remainingSeconds = Math.max(0, Math.round(reviewContext.waitMinutes * 60) - 30);
        if (remainingSeconds > 0) {
          await step.sleep('wait-fallback-grace', `${remainingSeconds} seconds`);
        }
        reviewContext = await step.do(
          'recheck-review-quorum',
          () => checkReviewQuorum(contextFor(true))
        );
      }
    }
    if (reviewContext.skip) {
      return { status: 'skipped', reason: reviewContext.reason };
    }

    const batchResults = [];
    const totalBatches = reviewContext.batches.length;
    for (let i = 0; i < totalBatches; i++) {
      const batch = reviewContext.batches[i];
      // Retrying the whole step can bill another complete model pass.
      const retry = { retries: { limit: 1, delay: '30 seconds', backoff: 'constant' } };
      const result = await step.do(`review-batch-${i + 1}`, retry, async () => {
        const messages = buildReviewMessages({
          pr: reviewContext.pr,
          diffText: batch.diffText,
          truncated: reviewContext.truncated,
          agentsMd: reviewContext.agentsMd,
          relatedFiles: i === 0 ? reviewContext.relatedFiles : [],
          batchIndex: i,
          totalBatches,
          allFiles: reviewContext.allReviewableFiles,
          fileStatusList: reviewContext.fileStatusList || [],
          skippedFiles: reviewContext.skippedFiles || [],
          previousReview: i === 0 ? reviewContext.previousReview : null,
          incrementalDiffText: i === 0 ? reviewContext.incrementalDiffText : '',
          dismissRequests: i === 0 ? (reviewContext.dismissRequests || []) : [],
          authorReplies: i === 0 ? (reviewContext.authorReplies || []) : [],
          lightweight: Boolean(reviewContext.lightweight),
        });
        try {
          const crossReview = requiredProviderCountForReview({
            allFiles: reviewContext.allReviewableFiles,
            diffText: batch.diffText,
          }) > 1;
          if (unifiedMode) {
            const reviewer = createResilientReviewer({ env: this.env });
            return await reviewer.review({
              messages,
              repo: `${owner}/${repo}`,
              prNumber,
              headSha,
              crossReview,
            });
          }
          return await executeReviewWithFallback({
            env: this.env,
            messages,
            repo: `${owner}/${repo}`,
            prNumber,
            headSha,
            crossReview,
          });
        } catch (error) {
          const quotaExhausted = isQuotaExhaustedError(error);
          if (quotaExhausted || isNonRetryableProviderError(error)) {
            const reason = classifyProviderFailureReason(error);
            if (!unifiedMode && providerRole === 'primary') {
              if (quotaExhausted) {
                tripPrimaryCircuit(provider, reason, cooldownMinutes);
              }
              await postPrimaryUnavailableOnce({
                env: this.env,
                owner,
                repo,
                prNumber,
                installationId,
                headSha,
                provider,
                reason,
              });
            } else {
              await postFallbackUnavailableOnce({
                env: this.env,
                owner,
                repo,
                prNumber,
                installationId,
                headSha,
                provider,
                reason,
                attempts: error?.attempts,
              });
            }
            if (unifiedMode && quotaExhausted && this.env.REVIEW_HEALTH_KV) {
              const pause = quotaPause(event.payload, error.attempts, reviewContext.recoveryTarget, Date.now());
              if (pause) return {pause};
            }
            throw new NonRetryableError(error.message);
          }
          throw error;
        }
      });
      if (result.pause) {
        return resumeReview({
          step,
          payload: event.payload,
          pause: result.pause,
          health: () => createResilientReviewer({ env: this.env }).getHealth(),
          current: async () => {
            const jwt = await createAppJwt(this.env.GITHUB_APP_ID, this.env.GITHUB_APP_PRIVATE_KEY);
            const token = await getInstallationToken(jwt, installationId);
            return fetchPrHead(owner, repo, prNumber, token);
          },
          create: input => this.env.PR_REVIEW_WORKFLOW.create(input),
        });
      }
      batchResults.push(result);
    }

    const assetFindings = Array.isArray(reviewContext.assetFindings) ? reviewContext.assetFindings : [];
    const skippedAssets = Array.isArray(reviewContext.skippedAssets) ? reviewContext.skippedAssets : [];
    const skippedFiles = Array.isArray(reviewContext.skippedFiles) ? reviewContext.skippedFiles : [];
    const merged = reviewContext.carryForward
      ? buildCarryForwardResult({
          provider,
          fromHeadSha: reviewContext.carryForward.fromHeadSha,
          baseFilesCount: reviewContext.carryForward.baseFilesCount,
        })
      : batchResults.length
        ? mergeBatchVerdicts(batchResults)
        : buildDeterministicNonCodeResult({
            provider,
            assetFindings,
            skippedAssets,
            skippedFiles,
          });
    if (batchResults.length && assetFindings.length) {
      merged.verdict = {
        ...merged.verdict,
        unresolved_findings: true,
        findings: [...assetFindings, ...(merged.verdict.findings || [])],
      };
    }

    const posted = await step.do('post-receipt-comment', async () => {
      const jwt = await createAppJwt(this.env.GITHUB_APP_ID, this.env.GITHUB_APP_PRIVATE_KEY);
      const token = await getInstallationToken(jwt, installationId);
      const body = formatReceiptComment({
        publicRepo: reviewContext.pr.publicRepo,
        headSha,
        provider: merged.provider,
        model: merged.model,
        verdict: merged.verdict,
        truncated: reviewContext.truncated,
        ...(!reviewContext.previousReview && {
          batchResults,
          batchCount: totalBatches,
          fallbackRole: providerRole === 'fallback',
        }),
        skippedAssets,
      });
      const postResult = await postPrCommentIfHeadCurrent({
        owner,
        repo,
        prNumber,
        expectedHeadSha: headSha,
        body,
        token,
        allowDraft,
      });
      if (!postResult.posted) {
        return { skipped: true, reason: postResult.reason };
      }
      return { skipped: false };
    });
    if (posted?.skipped) {
      return { status: 'skipped', reason: posted.reason, headSha };
    }

    return {
      status: 'reviewed',
      headSha,
      provider: merged.provider,
      model: merged.model,
      batches: totalBatches,
      truncated: reviewContext.truncated,
      unresolved: merged.verdict.unresolved_findings,
      requiredProviders: reviewContext.requiredProviders,
      existingProviders: reviewContext.existingProviders,
    };
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== 'POST') return new Response('Method Not Allowed', { status: 405 });
    const rawBody = await request.text();
    const sig = request.headers.get('X-Hub-Signature-256') || '';
    if (!(await verifyWebhookSignature(rawBody, sig, env.GITHUB_WEBHOOK_SECRET))) {
      return new Response('Invalid signature', { status: 401 });
    }

    const eventName = request.headers.get('X-GitHub-Event') || '';
    const payload = JSON.parse(rawBody);

    // Passive auto-wake / auto-dormant tracking for Codex & Claude subscriptions.
    if (eventName === 'issue_comment' && payload?.action === 'created' && payload?.issue?.pull_request) {
      const subSender = classifySubscriptionWebhookSender(payload?.comment?.user?.login || '');
      if (subSender) {
        const store = createHealthStore(env);
        if (isSubscriptionQuotaOrErrorComment(payload?.comment?.body || '', payload?.comment?.user?.login || '')) {
          await markSubscriptionDormant(store, subSender, 'quota_exhausted');
        } else {
          await markSubscriptionActive(store, subSender);
        }
      }
    } else if (eventName === 'pull_request_review' && payload?.action === 'submitted') {
      const subSender = classifySubscriptionWebhookSender(payload?.review?.user?.login || '');
      if (subSender) {
        const store = createHealthStore(env);
        if (isSubscriptionQuotaOrErrorComment(payload?.review?.body || '', payload?.review?.user?.login || '')) {
          await markSubscriptionDormant(store, subSender, 'quota_exhausted');
        } else {
          await markSubscriptionActive(store, subSender);
        }
      }
    }

    const plan = planPullRequestWebhook({
      eventName,
      payload,
      mentionHandle: env.REVIEW_MENTION_HANDLE || '@ai-reviewer review',
      fallbackWaitMinutes: env.FALLBACK_WAIT_MINUTES ?? '12',
    });
    if (plan.action === 'ignore') {
      return new Response(plan.reason, { status: 202 });
    }

    const { owner, repo, installationId, prNumber, immediate, forceProvider, allowDraft } = plan;
    let headSha = plan.headSha || null;
    if (plan.action === 'fetch_and_dispatch') {
      const jwt = await createAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY);
      const token = await getInstallationToken(jwt, installationId);
      const pr = await fetchPrHead(owner, repo, prNumber, token);
      if (shouldSkipPrState(pr, { allowDraft })) {
        return new Response('Closed or draft skipped', { status: 202 });
      }
      headSha = pr.head?.sha || null;
    }

    if (!prNumber || !headSha) return new Response('Missing PR head', { status: 202 });
    const baseId = `${owner}-${repo}-${prNumber}-${headSha.slice(0, 12)}`.replace(/[^A-Za-z0-9_-]/g, '_');
    const instanceId = plan.source === 'issue_comment'
      ? `${baseId}-m${String(plan.commentId || Date.now())}`
      : baseId;
    try {
      await env.PR_REVIEW_WORKFLOW.create({
        id: instanceId,
        params: {
          owner,
          repo,
          prNumber,
          installationId,
          headSha,
          mode: plan.mode || 'review',
          commentId: plan.commentId || null,
          eventAction: plan.eventAction || '',
          immediate,
          forceProvider,
          allowDraft,
        },
      });
    } catch (error) {
      if (/already exists/i.test(String(error?.message || ''))) {
        return Response.json({ accepted: true, duplicate: true, instanceId }, { status: 202 });
      }
      throw error;
    }

    return Response.json({ accepted: true, instanceId }, { status: 202 });
  },

  async scheduled(_controller, env) {
    const reviewer = createResilientReviewer({ env });
    await reviewer.refreshHealth();
  },
};
