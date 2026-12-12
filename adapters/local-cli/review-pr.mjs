#!/usr/bin/env node
// Mac mini / local-cli adapter for private repositories.
// Posts a DeepSeek receipt with the private GitHub App. Codex and Claude are
// the subscription reviewers; this command does nothing while either flag is on.

import { readFileSync, realpathSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createAppJwt } from '../../packages/review-core/crypto.mjs';
import { getInstallationToken, fetchPrContext, fetchRepoFile, postPrComment } from '../../packages/review-core/github.mjs';
import {
  collectBatchReviewers,
  reviewerProvidersFromEnv,
  extractReferencedPaths,
  buildReviewDiff,
  findPreviousReview,
  trustedReviewerLogins,
  fetchCompareDiff,
  selectIncrementalReview,
  selectFilesForIncrementalReview,
  isLowRiskAutomatedPr,
  prFileStatusListFromFiles,
  findLatestReceiptForHead,
  applyDismissToReceipt,
  ownerLoginsFromEnv,
  builderLoginsFromEnv,
  collectAuthorDismissRequests,
  collectAuthorDiscussionComments,
  isSvgPath,
  maxStaticAssetBytesFromEnv,
} from '../../packages/review-core/policy.mjs';
import {
  buildReviewMessages,
  reviewPathsFromFiles,
  requiredProviderCountForReview,
  executeReviewWithFallback,
} from '../../packages/review-core/provider.mjs';
import { formatReceiptComment } from '../../packages/review-core/receipt.mjs';
import {
  enabledSubscriptionProviders,
  INDEPENDENT_REVIEW_COUNT,
  fallbackGraceMinutesFromEnv,
  flagsFromEnv,
  normalizeApiReviewerRole,
  planApiReviewer,
} from '../../packages/review-core/route.mjs';

function normalizePrivateKeyPem(pem) {
  const text = String(pem || '');
  if (text.includes('BEGIN PRIVATE KEY')) return text;
  return createPrivateKey(text).export({ type: 'pkcs8', format: 'pem' }).toString();
}

export function parseArgs(argv) {
  const args = { dryRun: false, force: false, dismissReason: '', dismissFiles: [], dismissedBy: '' };
  let sawDismissFlag = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo') args.repo = argv[++i];
    else if (a === '--pr') args.pr = Number(argv[++i]);
    else if (a === '--dry-run') args.dryRun = true;
    else if (a === '--force') args.force = true;
    else if (a === '--dismiss') {
      sawDismissFlag = true;
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('--dismiss requires a non-empty reason');
      }
      args.dismissReason = String(argv[++i] || '').trim();
    } else if (a === '--file') {
      const f = String(argv[++i] || '').trim();
      if (f) args.dismissFiles.push(f);
    } else if (a === '--dismissed-by') args.dismissedBy = String(argv[++i] || '').trim();
  }
  if (!args.repo || !args.repo.includes('/') || !args.pr) {
    throw new Error(
      'Usage: review-pr.mjs --repo <owner/name> --pr <number> [--dry-run] [--force] [--dismiss <reason> [--file <path>] [--dismissed-by <login>]]'
    );
  }
  if (sawDismissFlag && !args.dismissReason) {
    throw new Error('--dismiss requires a non-empty reason');
  }
  if (!sawDismissFlag && (args.dismissFiles.length > 0 || args.dismissedBy)) {
    throw new Error('--file and --dismissed-by can only be used with --dismiss');
  }
  return args;
}

function waitForMinutes(minutes) {
  return new Promise(resolve => setTimeout(resolve, Math.max(0, minutes) * 60_000));
}

export async function decideLocalReview({
  provider,
  role,
  reviewerLogin,
  existingReviewers,
  attemptedReviewers,
  existingProviders,
  requiredProviders,
  forceProvider = false,
  graceMinutes,
  refreshProviders,
  headSha = '',
  wait = waitForMinutes,
}) {
  const decide = (providers, waitedForFallback) => planApiReviewer({
    provider,
    role,
    reviewerLogin,
    existingReviewers,
    attemptedReviewers,
    existingProviders: providers,
    requiredProviders,
    forceProvider,
    graceMinutes,
    waitedForFallback,
  });

  let providers = existingProviders;
  let decision = decide(providers, false);
  if (decision.run || decision.waitMinutes <= 0) {
    return { decision, existingProviders: providers };
  }

  await wait(decision.waitMinutes);
  if (refreshProviders) {
    const refreshed = await refreshProviders();
    if (refreshed && !Array.isArray(refreshed)) {
      const refreshedHeadSha = String(refreshed.headSha || '');
      // An unknown refreshed head cannot prove the cached head is still current.
      if (headSha && refreshedHeadSha !== headSha) {
        return {
          decision: { run: false, waitMinutes: 0, role, reason: 'head_superseded' },
          existingProviders: providers,
          headSha: refreshedHeadSha,
          superseded: true,
        };
      }
      if (Array.isArray(refreshed.existingReviewers)) {
        existingReviewers = refreshed.existingReviewers;
        attemptedReviewers = refreshed.attemptedReviewers;
      }
      providers = Array.isArray(refreshed.providers) ? refreshed.providers : providers;
    } else if (Array.isArray(refreshed)) {
      providers = refreshed;
    }
  }
  decision = decide(providers, true);
  return { decision, existingProviders: providers };
}

export async function refreshPrAfterWait({
  createJwt,
  getInstallationToken: fetchInstallationToken,
  fetchPrContext: fetchContext,
  installationId,
  owner,
  repo,
  prNumber,
  expectedHeadSha = '',
}) {
  const jwt = await createJwt();
  const token = await fetchInstallationToken(jwt, installationId);
  const ctx = await fetchContext(owner, repo, prNumber, token);
  const headSha = String(ctx?.pr?.head?.sha || '');
  return {
    token,
    ctx,
    headSha,
    superseded: Boolean(expectedHeadSha && headSha !== expectedHeadSha),
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const enabledSubscriptions = enabledSubscriptionProviders(flagsFromEnv(process.env));
  const [owner, repo] = args.repo.split('/');
  const appId = process.env.LOCAL_REVIEWER_APP_ID;
  const installationId = process.env.LOCAL_REVIEWER_INSTALLATION_ID;
  const keyPath = process.env.LOCAL_REVIEWER_PRIVATE_KEY_PATH;
  const rawPem = process.env.LOCAL_REVIEWER_PRIVATE_KEY || (keyPath ? readFileSync(keyPath, 'utf8') : '');
  if (!appId || !installationId || !rawPem) {
    throw new Error('Set LOCAL_REVIEWER_APP_ID, LOCAL_REVIEWER_INSTALLATION_ID, and LOCAL_REVIEWER_PRIVATE_KEY(_PATH)');
  }
  if (!String(process.env.REVIEWER_LOGIN || '').trim()) {
    throw new Error('Set REVIEWER_LOGIN to the authenticated GitHub App bot login');
  }

  const keyPem = normalizePrivateKeyPem(rawPem);
  const jwt = await createAppJwt(appId, keyPem);
  let token = await getInstallationToken(jwt, installationId);
  const ctx = await fetchPrContext(owner, repo, args.pr, token);
  const headSha = ctx.pr.head.sha;

  const provider = String(process.env.AI_REVIEW_PROVIDER || 'deepseek').trim().toLowerCase();
  if (args.dismissReason) {
    const latestReceipt = findLatestReceiptForHead(ctx.comments, headSha, {
      reviewerLogin: process.env.REVIEWER_LOGIN || '',
      provider,
    });
    const updated = applyDismissToReceipt(latestReceipt, {
      files: args.dismissFiles,
      dismissedBy: args.dismissedBy || process.env.REVIEW_OWNER_LOGIN || 'owner',
      reason: args.dismissReason,
    });
    if (!updated.changed) {
      console.log(`No matching findings to dismiss (${updated.reason}).`);
      return;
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
    if (args.dryRun) {
      console.log(body);
      return;
    }
    await postPrComment(owner, repo, args.pr, body, token);
    console.log(`Posted dismissed receipt for ${args.repo}#${args.pr} at ${headSha.slice(0, 7)}`);
    return;
  }

  const role = normalizeApiReviewerRole(process.env.AI_REVIEW_PROVIDER_ROLE || 'primary');
  const reviewerProviders = reviewerProvidersFromEnv(process.env);
  const trustedLogins = trustedReviewerLogins({
    reviewerProviders,
    enabledSubscriptionProviders: enabledSubscriptions,
  });
  const collectReviewers = comments => collectBatchReviewers(comments, headSha, {
    reviewerProviders,
    enabledSubscriptionProviders: enabledSubscriptions,
  });
  const requiredProviders = INDEPENDENT_REVIEW_COUNT;
  // A fallback invocation waits the grace window, then re-checks for a primary
  // receipt. --force skips the wait but still never duplicates an own receipt.
  const { decision, superseded, headSha: refreshedHeadSha } = await decideLocalReview({
    provider,
    role,
    reviewerLogin: process.env.REVIEWER_LOGIN,
    ...collectReviewers(ctx.comments),
    requiredProviders,
    forceProvider: args.force,
    graceMinutes: fallbackGraceMinutesFromEnv(process.env),
    headSha,
    refreshProviders: async () => {
      // Installation tokens are short-lived; the grace wait can outlive one.
      const refreshed = await refreshPrAfterWait({
        createJwt: () => createAppJwt(appId, keyPem),
        getInstallationToken,
        fetchPrContext,
        installationId,
        owner,
        repo,
        prNumber: args.pr,
        expectedHeadSha: headSha,
      });
      token = refreshed.token;
      return {
        ...collectReviewers(refreshed.ctx.comments),
        headSha: refreshed.headSha,
      };
    },
  });
  if (superseded) {
    console.log(
      `PR head moved from ${headSha.slice(0, 7)} to ${refreshedHeadSha.slice(0, 7)} while waiting; skipping review.`
    );
    return;
  }
  if (!decision.run) {
    console.log(`Review quorum already satisfied (${decision.reason}); ${provider} is not required for this PR.`);
    return;
  }

  let incremental = null;
  const previousReview = findPreviousReview(ctx.comments, { headSha, trustedLogins });
  const lowRiskAutomated = isLowRiskAutomatedPr({
    pr: ctx.pr,
    files: ctx.files,
    requiredProviders,
  });
  if (previousReview && lowRiskAutomated && !args.force) {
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
  const maxAssetBytes = maxStaticAssetBytesFromEnv(process.env);
  const { diffText, truncated, includedFiles, skippedFiles, skippedAssets, assetFindings } = buildReviewDiff(
    filesToReview,
    60000,
    { maxAssetBytes }
  );
  const ownerLogins = ownerLoginsFromEnv(process.env);
  const builderLogins = builderLoginsFromEnv(process.env);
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
  const refPaths = (lowRiskAutomated || !diffText) ? [] : extractReferencedPaths(filesToReview, 3);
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

  let result;
  if (!diffText && (skippedAssets.length > 0 || assetFindings.length > 0)) {
    result = {
      provider,
      model: 'deterministic-asset-check',
      verdict: {
        summary: assetFindings.length
          ? `Deterministic static asset check flagged ${assetFindings.length} issue(s).`
          : `Deterministic static asset checks passed for ${skippedAssets.length} file(s); no code diff to review.`,
        unresolved_findings: assetFindings.length > 0,
        findings: assetFindings,
      },
    };
  } else {
    const messages = buildReviewMessages({
      pr: ctx.pr,
      diffText,
      truncated,
      agentsMd: ctx.agentsMd,
      relatedFiles,
      allFiles: reviewPathsFromFiles(ctx.files).length ? reviewPathsFromFiles(ctx.files) : includedFiles,
      fileStatusList: prFileStatusListFromFiles(ctx.files),
      skippedFiles,
      previousReview: incremental?.previousReview || null,
      incrementalDiffText: incremental?.incrementalDiffText || '',
      dismissRequests,
      authorReplies,
      lightweight: lowRiskAutomated,
    });

    result = await executeReviewWithFallback({
      env: process.env,
      messages,
      repo: args.repo.toLowerCase(),
      prNumber: args.pr,
      headSha,
      crossReview: requiredProviderCountForReview({ allFiles: reviewPathsFromFiles(ctx.files) }) > 1,
    });
    if (assetFindings.length) {
      result = {
        ...result,
        verdict: {
          ...result.verdict,
          unresolved_findings: true,
          findings: [...assetFindings, ...(result.verdict.findings || [])],
        },
      };
    }
  }

  const body = formatReceiptComment({
    publicRepo: ctx.pr.base?.repo?.private !== true,
    headSha,
    provider: result.provider,
    model: result.model,
    verdict: result.verdict,
    truncated,
    ...(diffText && !incremental && {
      batchResults: [result],
      batchCount: 1,
      fallbackRole: role === 'fallback',
    }),
    skippedAssets,
  });
  if (args.dryRun) {
    console.log(body);
    return;
  }
  await postPrComment(owner, repo, args.pr, body, token);
  console.log(`Posted ${result.provider} receipt for ${args.repo}#${args.pr} at ${headSha.slice(0, 7)}`);
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  main().catch(err => {
    console.error(err.message);
    process.exit(1);
  });
}
