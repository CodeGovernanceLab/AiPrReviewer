// Pure routing, diff trimming, receipt detection, and re-review helpers for review-core.
import { isSubscriptionQuotaOrErrorComment } from './health.mjs';

export const RECEIPT_MARKERS = [
  'ai-review-receipt:v1',
  'codex-review-receipt:v1',
  'codex-review-state:v1',
];

export const QUOTA_PATTERN = /\b(?:usage\s+limit|rate\s*limit|quota\s+(?:exceeded|reached|exhausted)|out\s+of\s+credits?|limit\s+reached|try\s+again\s+later)\b|额度已用完|达到上限/i;

const SKIP_DIFF_PATH = /(?:^|\/)(?:package-lock\.json|uv\.lock|poetry\.lock|yarn\.lock|pnpm-lock\.yaml|cargo\.lock|gemfile\.lock)$|(?:^|\/)fixtures(?:\/|$)/i;
const GENERATED_ASSET_PATH = /(?:^|\/)(?:v2_asset_map\.js|strategy_profiles_asset\.js|display_names_data\.js|runtime-catalog-projection\.json)$/i;
const ROUTINE_BRANCH_RE = /^(?:chore\/bump-|docs\/|dependabot\/)/i;
const DOC_ONLY_PATH_RE = /\.(?:md|txt|rst)$/i;
const AUTOMATED_BOT_LOGINS = new Set([
  'dependabot[bot]',
  'renovate[bot]',
  'github-actions[bot]',
]);

function extractMarkerPayload(body, marker) {
  const idx = body.indexOf(marker);
  if (idx < 0) return null;
  const start = idx + marker.length;
  const end = body.indexOf('-->', start);
  if (end < 0) return null;
  const raw = body.slice(start, end).trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

const RECEIPT_FINDING_LINE_RE = /^\s*[-*]\s*\*\*\[([A-Za-z]+)\]\*\*\s*(.+?)(?:\s*\(`?(F-[0-9a-f]{8})`?\))?\s*:\s*(.+)$/i;
export const REVIEW_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
export const BLOCKING_SEVERITIES = new Set(['critical', 'high', 'medium']);
export const OWNER_ONLY_DISMISS_SEVERITIES = new Set(['critical', 'high']);

export function isOwnerOnlyDismissSeverity(severity) {
  return OWNER_ONLY_DISMISS_SEVERITIES.has(String(severity || '').trim().toLowerCase());
}

export function canAuthorizeDismissBatch(matchedFindings = [], { isOwner = false } = {}) {
  if (isOwner) return true;
  return !(Array.isArray(matchedFindings) ? matchedFindings : []).some(
    f => isOwnerOnlyDismissSeverity(f?.severity),
  );
}

export function isStaleHeadBeforePost(pr, expectedHeadSha, { allowDraft = true } = {}) {
  if (!pr || !expectedHeadSha) return true;
  if (shouldSkipPrState(pr, { allowDraft })) return true;
  return String(pr?.head?.sha || '') !== String(expectedHeadSha);
}
const COMPARE_SHA_RE = /^[0-9a-f]{7,64}$/i;
const DEFAULT_MANIFEST_MAX_ENTRIES = 300;
const STATIC_ASSET_EXT_RE = /\.(?:svg|png|jpe?g|webp|ico|woff2?|ttf|otf|eot)$/i;
const SVG_EXT_RE = /\.svg$/i;
export const DEFAULT_MAX_STATIC_ASSET_BYTES = 512 * 1024;
const AUTHOR_DISMISS_LINE_RE = /^\s*ai-review\s*:\s*dismiss\s+`?([A-Za-z0-9_.:-]+)`?\s+(.+)$/i;
const utf8Encoder = new TextEncoder();

export function computeFindingId(finding = {}) {
  const sev = String(finding?.severity || 'medium').trim().toLowerCase();
  const file = normalizeRepoPath(finding?.file || 'general').toLowerCase() || 'general';
  const msg = sanitizeSingleLine(finding?.message || '').toLowerCase();
  const input = `${sev}|${file}|${msg}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `F-${hash.toString(16).padStart(8, '0')}`;
}

export function maxStaticAssetBytesFromEnv(env = {}, fallback = DEFAULT_MAX_STATIC_ASSET_BYTES) {
  const raw = env?.MAX_STATIC_ASSET_BYTES;
  if (raw == null || String(raw).trim() === '') return fallback;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 1) {
    throw new Error(`Invalid MAX_STATIC_ASSET_BYTES: ${raw}`);
  }
  return Math.trunc(parsed);
}

export function isStaticAssetPath(filename = '') {
  return STATIC_ASSET_EXT_RE.test(String(filename || '').trim());
}

export function isSvgPath(filename = '') {
  return SVG_EXT_RE.test(String(filename || '').trim());
}

function decodeBasicXmlEntities(text) {
  return String(text || '')
    .replace(/&#x([0-9a-f]+);?/gi, (_m, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&#([0-9]+);?/g, (_m, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&colon;/gi, ':')
    .replace(/&tab;/gi, '\t')
    .replace(/&newline;/gi, '\n');
}

export function inspectSvgContent(svgText = '') {
  const raw = String(svgText || '');
  const decoded = decodeBasicXmlEntities(raw);
  const violations = [];
  if (/<\s*(?:[a-z0-9_-]+\s*:\s*)?script\b/i.test(raw) || /<\s*(?:[a-z0-9_-]+\s*:\s*)?script\b/i.test(decoded)) {
    violations.push('contains <script> element (script element disallowed)');
  }
  if (/(?:^|[\s"'/>])on[a-z]+\s*=/i.test(raw) || /(?:^|[\s"'/>])on[a-z]+\s*=/i.test(decoded)) {
    violations.push('contains inline on*= event handler');
  }
  const normalizedJs = decoded.replace(/[\u0000-\u0020]+/g, '');
  if (/javascript\s*:/i.test(raw) || /javascript:/i.test(normalizedJs)) {
    violations.push('contains javascript: URI');
  }
  if (/<\s*(?:[a-z0-9_-]+\s*:\s*)?foreignObject\b/i.test(raw) || /<\s*(?:[a-z0-9_-]+\s*:\s*)?foreignObject\b/i.test(decoded)) {
    violations.push('contains <foreignObject> element');
  }
  const hrefRe = /(?:^|[\s<])(?:xlink\s*:\s*)?href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let hasExternalHref = false;
  for (const source of [raw, decoded]) {
    hrefRe.lastIndex = 0;
    let match;
    while ((match = hrefRe.exec(source)) !== null) {
      const val = String(match[1] ?? match[2] ?? match[3] ?? '').trim();
      if (val && !val.startsWith('#')) {
        hasExternalHref = true;
        break;
      }
    }
    if (hasExternalHref) break;
  }
  if (hasExternalHref) {
    violations.push('contains external href/xlink:href reference');
  }
  return { safe: violations.length === 0, violations };
}

function extractAddedPatchText(patch = '') {
  const lines = [];
  for (const line of String(patch || '').split('\n')) {
    if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) continue;
    if (line.startsWith('+') || line.startsWith(' ')) {
      lines.push(line.slice(1));
    }
  }
  return lines.join('\n');
}

export function inspectStaticAsset(file = {}, { maxAssetBytes = DEFAULT_MAX_STATIC_ASSET_BYTES } = {}) {
  const filename = String(file?.filename || '').trim();
  if (!filename || !isStaticAssetPath(filename)) {
    return { isAsset: false };
  }
  const status = String(file?.status || 'modified').trim().toLowerCase();
  if (status === 'removed') {
    return { isAsset: true, safe: true, skipped: true, kind: isSvgPath(filename) ? 'svg-asset' : 'binary-asset' };
  }
  const limit = Number.isFinite(maxAssetBytes) && maxAssetBytes > 0
    ? Math.trunc(maxAssetBytes)
    : DEFAULT_MAX_STATIC_ASSET_BYTES;
  const hasContent = typeof file?.content === 'string';
  const hasPatch = typeof file?.patch === 'string' && file.patch.length > 0;
  const textForScan = hasContent ? file.content : (hasPatch ? extractAddedPatchText(file.patch) : '');
  const measuredBytes = Number.isFinite(file?.size) && file.size >= 0
    ? Math.trunc(file.size)
    : (textForScan ? utf8Encoder.encode(textForScan).length : 0);

  if (measuredBytes > limit) {
    return {
      isAsset: true,
      safe: false,
      skipped: false,
      finding: {
        severity: 'medium',
        file: filename,
        message: `Static asset exceeds max allowed size (${measuredBytes} bytes > ${limit} bytes limit).`,
      },
    };
  }

  if (isSvgPath(filename)) {
    const isEmptyOrRename = status === 'renamed' && (file.additions ?? 0) === 0 && (file.deletions ?? 0) === 0;
    if (!hasContent && !hasPatch && !isEmptyOrRename) {
      return {
        isAsset: true,
        safe: false,
        skipped: false,
        finding: {
          severity: 'high',
          file: filename,
          message: 'SVG asset content unavailable for deterministic security scan; verify file size and contents.',
        },
      };
    }
    const scan = inspectSvgContent(textForScan);
    if (!scan.safe) {
      return {
        isAsset: true,
        safe: false,
        skipped: false,
        finding: {
          severity: 'high',
          file: filename,
          message: `Unsafe SVG asset blocked by deterministic check: ${scan.violations.join('; ')}.`,
        },
      };
    }
    return { isAsset: true, safe: true, skipped: true, kind: 'svg-asset' };
  }

  return { isAsset: true, safe: true, skipped: true, kind: 'binary-asset' };
}
const FILE_STATUS_CODES = {
  added: 'A',
  modified: 'M',
  removed: 'D',
  renamed: 'R',
  copied: 'C',
  changed: 'M',
};

function sanitizeSingleLine(value) {
  return String(value || '').replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').replace(/```+/g, '').trim();
}

function normalizeRepoPath(value) {
  return sanitizeSingleLine(value).replace(/^`+|`+$/g, '').replace(/^\.\//, '').replace(/\/+/g, '/');
}

export function prFileStatusListFromFiles(files = []) {
  return (Array.isArray(files) ? files : [])
    .filter(file => Boolean(sanitizeSingleLine(file?.filename)))
    .map(file => ({
      filename: file.filename,
      status: file.status,
      ...(file.previous_filename ? { previous_filename: file.previous_filename } : {}),
    }));
}

export function summarizePrFileStatuses(files = []) {
  const counts = { total: 0, added: 0, modified: 0, removed: 0, renamed: 0, copied: 0 };
  for (const file of Array.isArray(files) ? files : []) {
    const filename = sanitizeSingleLine(file?.filename);
    if (!filename) continue;
    counts.total += 1;
    const status = String(file?.status || 'modified').trim().toLowerCase();
    if (status === 'added') counts.added += 1;
    else if (status === 'removed') counts.removed += 1;
    else if (status === 'renamed') counts.renamed += 1;
    else if (status === 'copied') counts.copied += 1;
    else counts.modified += 1;
  }
  return counts;
}

// Formats GitHub PR file metadata as a git diff --name-status manifest.
// Prioritizes removed (D) and renamed (R) entries when truncating large PRs so
// reviewers can always verify whether a deleted test's component was deleted too.
export function formatPrFileNameStatus(files = [], { maxEntries = DEFAULT_MANIFEST_MAX_ENTRIES } = {}) {
  const counts = summarizePrFileStatuses(files);
  const priority = [];
  const rest = [];
  for (const file of Array.isArray(files) ? files : []) {
    const filename = sanitizeSingleLine(file?.filename);
    if (!filename) continue;
    const status = String(file?.status || 'modified').trim().toLowerCase();
    const code = FILE_STATUS_CODES[status] || 'M';
    const previous = sanitizeSingleLine(file?.previous_filename);
    const line = (code === 'R' || code === 'C') && previous && previous !== filename
      ? `${code}\t${previous} -> ${filename}`
      : `${code}\t${filename}`;
    if (code === 'D' || code === 'R') priority.push(line);
    else rest.push(line);
  }
  const ordered = [...priority, ...rest];
  const limit = Number.isSafeInteger(maxEntries) && maxEntries > 0 ? maxEntries : DEFAULT_MANIFEST_MAX_ENTRIES;
  const shown = ordered.slice(0, limit);
  const omitted = Math.max(0, ordered.length - shown.length);
  const lines = omitted > 0 ? [...shown, `... (${omitted} more files omitted)`] : shown;
  return {
    text: lines.join('\n'),
    counts,
    total: ordered.length,
    omitted,
  };
}

export function extractMentionTarget(mentionHandle = '@ai-reviewer review') {
  const raw = String(mentionHandle || '').trim();
  const firstToken = raw.split(/\s+/)[0] || '';
  return firstToken.startsWith('@') ? firstToken : '@ai-reviewer';
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function parseDismissCommand(commentBody = '', { mentionHandle = '@ai-reviewer review' } = {}) {
  const body = String(commentBody || '');
  if (!body.trim()) return null;
  const target = extractMentionTarget(mentionHandle);
  const cmdRe = new RegExp(
    `(?:^|\\s)${escapeRegExp(target)}\\s+dismiss(?:-false-positive)?\\b([^\\r\\n]*)`,
    'i'
  );
  const match = cmdRe.exec(body);
  if (!match) return null;
  const rawArgs = String(match[1] || '').trim();
  const files = [];
  const seenFiles = new Set();
  const remaining = rawArgs.replace(/(?:^|\s)file:(`[^`]+`|\S+)/gi, (_full, pathToken) => {
    const cleaned = normalizeRepoPath(pathToken);
    if (cleaned && !seenFiles.has(cleaned)) {
      seenFiles.add(cleaned);
      files.push(cleaned);
    }
    return ' ';
  });
  const reason = sanitizeSingleLine(remaining).slice(0, 500);
  if (!reason) return null;
  return { action: 'dismiss', files, reason };
}

export function ownerLoginsFromEnv(env = {}) {
  const raw = String(env.REVIEW_OWNER_LOGINS || '').trim();
  if (!raw) return [];
  return [...new Set(
    raw
      .split(/[\s,]+/)
      .map(login => String(login || '').trim().toLowerCase())
      .filter(Boolean)
  )];
}

export function isAuthorizedDismissOwner(comment, { ownerLogins = [] } = {}) {
  const login = String(comment?.user?.login || '').trim().toLowerCase();
  const userType = String(comment?.user?.type || '').trim().toLowerCase();
  if (!login || userType === 'bot' || login.endsWith('[bot]')) return false;
  const explicitOwners = (Array.isArray(ownerLogins) ? ownerLogins : [...(ownerLogins || [])])
    .map(value => String(value || '').trim().toLowerCase())
    .filter(Boolean);
  if (explicitOwners.length) {
    return explicitOwners.includes(login);
  }
  return String(comment?.author_association || '').trim().toUpperCase() === 'OWNER';
}

export function findLatestReceiptForHead(
  comments = [],
  headSha = '',
  { reviewerLogin = '', provider = '' } = {}
) {
  const expectedLogin = String(reviewerLogin || '').trim().toLowerCase();
  // Fail closed when reviewer identity is unknown so forged user comments
  // cannot be laundered into trusted bot receipts.
  if (!headSha || !expectedLogin) return null;
  const expectedProvider = String(provider || '').trim().toLowerCase();
  let newest = null;
  let newestAt = -Infinity;
  let newestId = -Infinity;

  for (const comment of Array.isArray(comments) ? comments : []) {
    if (typeof comment?.body !== 'string' || !comment.body.includes('ai-review-receipt:v1')) continue;
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    if (login !== expectedLogin) continue;
    const payload = extractMarkerPayload(comment.body, 'ai-review-receipt:v1');
    const review = payload?.review;
    if (!review || review.commit_sha !== headSha) continue;
    if (review.status && String(review.status).toLowerCase() !== 'completed') continue;
    const receiptProvider = review.provider === 'central' ? expectedProvider : String(review.provider || '').trim().toLowerCase();
    if (expectedProvider && receiptProvider !== expectedProvider) continue;

    const ts = Date.parse(comment.updated_at || comment.created_at || '');
    const rank = Number.isFinite(ts) ? ts : -Infinity;
    const id = Number.isSafeInteger(comment?.id) ? comment.id : -Infinity;
    if (newest && (rank < newestAt || (rank === newestAt && id < newestId))) continue;
    newest = {
      commentId: comment?.id ?? null,
      provider: receiptProvider || expectedProvider || 'deepseek',
      model: String(review.model || '').trim() || 'unknown',
      coverage: String(review.coverage || '').trim().toLowerCase() === 'partial' ? 'partial' : 'complete',
      unresolvedFindings: typeof review.unresolved_findings === 'boolean'
        ? review.unresolved_findings
        : Number(review.unresolved_findings) > 0,
      findings: parseReceiptFindings(comment.body),
    };
    newestAt = rank;
    newestId = id;
  }
  return newest;
}

export function parseAuthorDismissRequests(commentBody = '') {
  const requests = [];
  const seen = new Set();
  for (const line of String(commentBody || '').split(/\r?\n/)) {
    const match = AUTHOR_DISMISS_LINE_RE.exec(line);
    if (!match) continue;
    const findingId = String(match[1] || '').trim().replace(/^`+|`+$/g, '');
    const reason = sanitizeSingleLine(match[2] || '').slice(0, 500);
    if (!findingId || !reason) continue;
    const key = findingId.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    requests.push({ findingId, reason });
  }
  return requests;
}

export function builderLoginsFromEnv(env = {}) {
  const raw = String(env.REVIEW_BUILDER_LOGINS || env.BUILDER_LOGIN || '').trim();
  if (!raw) return [];
  return [...new Set(
    raw
      .split(/[\s,]+/)
      .map(login => String(login || '').trim().toLowerCase())
      .filter(Boolean)
  )];
}

export function isAuthorizedAuthorOrOwner(
  comment,
  { prAuthorLogin = '', ownerLogins = [], builderLogins = [] } = {}
) {
  if (isAuthorizedDismissOwner(comment, { ownerLogins })) {
    return { authorized: true, isOwner: true };
  }
  const login = String(comment?.user?.login || '').trim().toLowerCase();
  if (!login) return { authorized: false, isOwner: false };
  const prAuthor = String(prAuthorLogin || '').trim().toLowerCase();
  if (prAuthor && login === prAuthor) {
    return { authorized: true, isOwner: false };
  }
  const builders = (Array.isArray(builderLogins) ? builderLogins : [...(builderLogins || [])])
    .map(v => String(v || '').trim().toLowerCase())
    .filter(Boolean);
  if (builders.includes(login)) {
    return { authorized: true, isOwner: false };
  }
  return { authorized: false, isOwner: false };
}

export function collectAuthorDismissRequests(
  comments = [],
  { prAuthorLogin = '', ownerLogins = [], builderLogins = [], sinceTimestamp = null } = {}
) {
  const cutoff = sinceTimestamp ? Date.parse(sinceTimestamp) : NaN;
  const collected = [];
  for (const comment of Array.isArray(comments) ? comments : []) {
    const body = typeof comment?.body === 'string' ? comment.body : '';
    if (!body) continue;
    const ts = Date.parse(comment?.updated_at || comment?.created_at || '');
    if (Number.isFinite(cutoff) && Number.isFinite(ts) && ts < cutoff) continue;
    const auth = isAuthorizedAuthorOrOwner(comment, { prAuthorLogin, ownerLogins, builderLogins });
    if (!auth.authorized) continue;
    const parsed = parseAuthorDismissRequests(body);
    for (const req of parsed) {
      collected.push({
        findingId: req.findingId,
        reason: req.reason,
        by: sanitizeSingleLine(comment?.user?.login || ''),
        isOwner: auth.isOwner,
        commentId: comment?.id ?? null,
      });
    }
  }
  return collected;
}

export function collectAuthorDiscussionComments(
  comments = [],
  { prAuthorLogin = '', ownerLogins = [], builderLogins = [], sinceTimestamp = null, maxComments = 6 } = {}
) {
  const cutoff = sinceTimestamp ? Date.parse(sinceTimestamp) : NaN;
  const out = [];
  for (const comment of Array.isArray(comments) ? comments : []) {
    const body = typeof comment?.body === 'string' ? comment.body.trim() : '';
    if (!body) continue;
    if (RECEIPT_MARKERS.some(m => body.includes(m)) || body.includes('agentops-state')) continue;
    const ts = Date.parse(comment?.updated_at || comment?.created_at || '');
    if (Number.isFinite(cutoff) && Number.isFinite(ts) && ts < cutoff) continue;
    const auth = isAuthorizedAuthorOrOwner(comment, { prAuthorLogin, ownerLogins, builderLogins });
    if (!auth.authorized) continue;
    out.push({
      by: sanitizeSingleLine(comment?.user?.login || ''),
      isOwner: auth.isOwner,
      body: body.slice(0, 800),
    });
  }
  return out.slice(-maxComments);
}

// Reconciles model-verified dismissal decisions against the current head receipt.
// Guardrails:
// 1. A finding is dismissed ONLY if the review model confirms the reason holds.
// 2. A non-owner author can NEVER unilaterally dismiss a HIGH finding on the same head.
export function reconcileModelDismissals({
  receipt,
  requests = [],
  modelVerdict = {},
  allowHighDismissal = false,
} = {}) {
  if (!receipt) return { changed: false, reason: 'no_receipt_for_head' };
  const activeFindings = (Array.isArray(receipt.findings) ? receipt.findings : []).map(f => ({
    ...f,
    id: f.id || computeFindingId(f),
  }));
  const requestedById = new Map();
  for (const req of Array.isArray(requests) ? requests : []) {
    const key = String(req?.findingId || '').trim().toLowerCase();
    if (key) requestedById.set(key, req);
  }
  const confirmedById = new Map();
  for (const item of Array.isArray(modelVerdict?.dismissed_findings) ? modelVerdict.dismissed_findings : []) {
    const key = String(item?.id || '').trim().toLowerCase();
    if (key) confirmedById.set(key, item);
  }

  const dismissedFindings = [];
  const rejectedHighIds = [];
  const remainingFindings = [];

  for (const finding of activeFindings) {
    const sev = String(finding.severity || 'medium').trim().toLowerCase();
    const idKey = finding.id.toLowerCase();
    const req = requestedById.get(idKey);
    const confirmed = confirmedById.get(idKey);
    if (!req) {
      remainingFindings.push(finding);
      continue;
    }
    if (OWNER_ONLY_DISMISS_SEVERITIES.has(sev) && !allowHighDismissal && !req.isOwner) {
      rejectedHighIds.push(finding.id);
      remainingFindings.push(finding);
      continue;
    }
    if (confirmed) {
      dismissedFindings.push({
        id: finding.id,
        severity: sev,
        file: finding.file,
        message: finding.message,
        by: req.by || 'author',
        reason: sanitizeSingleLine(confirmed.reason || req.reason),
      });
    } else {
      remainingFindings.push(finding);
    }
  }

  const knownIds = new Set(activeFindings.map(f => f.id.toLowerCase()));
  for (const finding of Array.isArray(modelVerdict?.findings) ? modelVerdict.findings : []) {
    if (!finding || typeof finding !== 'object') continue;
    const message = sanitizeSingleLine(finding.message || '');
    if (!message) continue;
    const normalized = {
      severity: String(finding.severity || 'medium').trim().toLowerCase(),
      file: normalizeRepoPath(finding.file || 'general') || 'general',
      message,
    };
    const id = finding.id || computeFindingId(normalized);
    const idKey = id.toLowerCase();
    if (knownIds.has(idKey)) continue;
    knownIds.add(idKey);
    remainingFindings.push({ ...normalized, id });
  }

  const remainingBlocking = remainingFindings.some(f => (
    BLOCKING_SEVERITIES.has(String(f?.severity || 'medium').trim().toLowerCase())
  ));

  if (!dismissedFindings.length) {
    return {
      changed: false,
      reason: rejectedHighIds.length ? 'high_requires_owner_or_code_fix' : 'dismissal_rejected_by_reviewer',
      rejectedHighIds,
      verdict: {
        summary: sanitizeSingleLine(modelVerdict?.summary || '') || (
          rejectedHighIds.length
            ? `Cannot unilaterally dismiss HIGH finding(s) (${rejectedHighIds.join(', ')}); fix the code or obtain owner confirmation.`
            : 'Reviewer could not confirm the false-positive claim; finding(s) remain unresolved.'
        ),
        unresolved_findings: remainingBlocking,
        findings: remainingFindings,
      },
      dismissedFindings: [],
    };
  }

  const primaryReq = requests[0] || {};
  const summaryParts = [
    sanitizeSingleLine(modelVerdict?.summary || '')
      || `Reviewer verified and dismissed ${dismissedFindings.length} false-positive finding(s).`,
  ];
  if (rejectedHighIds.length) {
    summaryParts.push(`HIGH finding(s) (${rejectedHighIds.join(', ')}) cannot be unilaterally dismissed by author.`);
  }
  return {
    changed: true,
    rejectedHighIds,
    verdict: {
      summary: summaryParts.join(' '),
      unresolved_findings: remainingBlocking,
      findings: remainingFindings,
    },
    dismissedFindings,
    dismissal: {
      by: sanitizeSingleLine(primaryReq.by || 'author'),
      reason: sanitizeSingleLine(dismissedFindings.map(d => `${d.id}: ${d.reason}`).join('; ')),
      comment_id: primaryReq.commentId ?? null,
      verified_by_model: true,
    },
  };
}

export function applyDismissToReceipt(
  receipt,
  { files = [], dismissedBy = '', reason = '', commentId = null, allowHigh = true } = {}
) {
  if (!receipt) return { changed: false, reason: 'no_receipt_for_head' };
  const targetFiles = new Set(
    (Array.isArray(files) ? files : []).map(normalizeRepoPath).filter(Boolean)
  );
  const findings = Array.isArray(receipt.findings) ? receipt.findings : [];
  const dismissedFindings = [];
  const remainingFindings = [];
  let blockedHigh = false;

  for (const finding of findings) {
    const sev = String(finding?.severity || 'medium').trim().toLowerCase();
    const file = normalizeRepoPath(finding?.file || '');
    const isBlocking = BLOCKING_SEVERITIES.has(sev);
    const matchesTarget = targetFiles.size === 0 || (file && targetFiles.has(file));
    if (isBlocking && matchesTarget) {
      if (OWNER_ONLY_DISMISS_SEVERITIES.has(sev) && !allowHigh) {
        blockedHigh = true;
        remainingFindings.push(finding);
      } else {
        dismissedFindings.push(finding);
      }
    } else {
      remainingFindings.push(finding);
    }
  }

  if (dismissedFindings.length === 0) {
    return {
      changed: false,
      reason: blockedHigh
        ? 'high_requires_owner_or_code_fix'
        : (!receipt.unresolvedFindings ? 'already_resolved' : 'no_matching_findings'),
    };
  }

  const remainingBlocking = remainingFindings.some(f => (
    BLOCKING_SEVERITIES.has(String(f?.severity || 'medium').trim().toLowerCase())
  ));
  const cleanBy = sanitizeSingleLine(dismissedBy);
  const cleanReason = sanitizeSingleLine(reason);
  const summary = remainingBlocking
    ? `Owner (@${cleanBy}) dismissed ${dismissedFindings.length} false-positive finding(s); remaining blocking findings still require attention.`
    : `Owner (@${cleanBy}) verified and dismissed ${dismissedFindings.length || 'the'} false-positive finding(s) as resolved: ${cleanReason}`;

  return {
    changed: true,
    verdict: {
      summary,
      unresolved_findings: remainingBlocking,
      findings: remainingFindings,
    },
    dismissedFindings,
    dismissal: {
      by: cleanBy,
      reason: cleanReason,
      comment_id: commentId ?? null,
      files: [...targetFiles],
    },
  };
}

// Receipts render findings as "- **[SEV]** file (`F-xxxxxxxx`): message" (id optional).
export function parseReceiptFindings(body) {
  const findings = [];
  for (const line of String(body || '').split('\n')) {
    const match = RECEIPT_FINDING_LINE_RE.exec(line);
    if (!match) continue;
    const severity = match[1].trim().toLowerCase();
    if (!REVIEW_SEVERITIES.has(severity)) continue;
    let file = match[2].trim();
    if (file.length >= 2 && file.startsWith('`') && file.endsWith('`')) {
      file = file.slice(1, -1).trim();
    }
    const message = match[4].trim();
    if (!message) continue;
    findings.push({ severity, file, message });
  }
  return findings;
}

// Returns the newest completed receipt from a trusted login on an earlier head.
export function findPreviousReview(comments, { headSha = '', trustedLogins = [] } = {}) {
  const trustedInput = typeof trustedLogins === 'string'
    ? [trustedLogins]
    : Array.isArray(trustedLogins) || trustedLogins instanceof Set
      ? [...trustedLogins]
      : Object.keys(trustedLogins || {});
  const trusted = new Set(
    trustedInput
      .map(login => String(login || '').trim().toLowerCase())
      .filter(Boolean)
  );
  if (!trusted.size) return null;

  let newest = null;
  let newestAt = -Infinity;
  for (const comment of Array.isArray(comments) ? comments : []) {
    if (typeof comment?.body !== 'string') continue;
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    if (!trusted.has(login)) continue;

    const marker = comment.body.includes('ai-review-receipt:v1')
      ? 'ai-review-receipt:v1'
      : comment.body.includes('codex-review-receipt:v1') ? 'codex-review-receipt:v1' : null;
    if (!marker) continue;
    const receipt = extractMarkerPayload(comment.body, marker);
    const review = receipt?.review;
    if (!review) continue;

    const commitSha = String(review.commit_sha || '').trim();
    if (!commitSha || commitSha === headSha) continue;
    if (review.status && String(review.status).toLowerCase() !== 'completed') continue;

    const timestamp = Date.parse(comment.updated_at || comment.created_at || '');
    const rank = Number.isFinite(timestamp) ? timestamp : -Infinity;
    // Strictly newer wins; tied/missing timestamps use later list order.
    if (newest && rank < newestAt) continue;
    newest = {
      headSha: commitSha,
      findings: parseReceiptFindings(comment.body),
      updatedAt: comment.updated_at || comment.created_at || null,
      unresolvedFindings: review.unresolved_findings !== false,
      coverage: String(review.coverage || '').trim().toLowerCase(),
      provider: String(review.provider || '').trim().toLowerCase(),
      model: String(review.model || '').trim(),
    };
    newestAt = rank;
  }
  return newest;
}

// The identities collectTrustedReviewProviders() accepts for this run.
export function trustedReviewerLogins({
  reviewerProviders = {},
  enabledSubscriptionProviders,
  codexEnabled,
  claudeEnabled,
} = {}) {
  const enabledSubscriptions = enabledSubscriptionSet({
    enabledSubscriptionProviders,
    codexEnabled,
    claudeEnabled,
  });
  const logins = new Set();
  for (const [login, providers] of normalizedReviewerProviders(reviewerProviders)) {
    const provider = [...providers][0];
    if ((provider === 'codex' || provider === 'claude') && !enabledSubscriptions.has(provider)) continue;
    logins.add(login);
  }
  if (enabledSubscriptions.has('codex')) {
    for (const login of TRUSTED_CODEX_LOGINS) logins.add(login);
  }
  if (enabledSubscriptions.has('claude')) {
    for (const login of TRUSTED_CLAUDE_LOGINS) logins.add(login);
  }
  return [...logins].sort();
}

// Only an ancestor previous head (GitHub compare status "ahead") is incremental.
export function selectIncrementalReview({ previousReview, compare, headSha = '' } = {}) {
  if (!previousReview?.headSha) return null;
  if (headSha && previousReview.headSha === headSha) return null;
  if (String(compare?.status || '').trim().toLowerCase() !== 'ahead') return null;
  const incrementalDiffText = String(compare?.diffText || '').trim();
  if (!incrementalDiffText) return null;
  const changedFiles = Array.isArray(compare?.changedFiles)
    ? [...new Set(compare.changedFiles.map(file => String(file || '').trim()).filter(Boolean))]
    : [];
  return {
    previousReview: {
      headSha: previousReview.headSha,
      ...(previousReview.updatedAt ? { updatedAt: previousReview.updatedAt } : {}),
      findings: Array.isArray(previousReview.findings) ? previousReview.findings : [],
    },
    incrementalDiffText,
    changedFiles,
  };
}

// Restricts re-review batches to files touched since the prior reviewed head
// plus any files cited in previous high/medium findings. Falls back to the full
// file list when incremental file metadata is unavailable or matches nothing.
export function selectFilesForIncrementalReview(files = [], incremental = null) {
  if (!Array.isArray(files) || !files.length) {
    return { files: [], incrementalOnly: false };
  }
  const changedFiles = Array.isArray(incremental?.changedFiles) ? incremental.changedFiles : [];
  if (!incremental || !changedFiles.length) {
    return { files, incrementalOnly: false };
  }
  const targetPaths = new Set(changedFiles.map(path => String(path || '').trim()).filter(Boolean));
  const priorFindings = Array.isArray(incremental?.previousReview?.findings)
    ? incremental.previousReview.findings
    : [];
  for (const finding of priorFindings) {
    const sev = String(finding?.severity || '').trim().toLowerCase();
    const file = String(finding?.file || '').trim();
    if ((sev === 'high' || sev === 'medium') && file && file !== 'general') {
      targetPaths.add(file);
    }
  }
  const filtered = files.filter(file => {
    const filename = String(file?.filename || '').trim();
    const previous = String(file?.previous_filename || '').trim();
    return (filename && targetPaths.has(filename)) || (previous && targetPaths.has(previous));
  });
  if (!filtered.length) {
    return { files, incrementalOnly: false };
  }
  return { files: filtered, incrementalOnly: true };
}

function compareFilesToDiff(files, onlyPaths = null) {
  if (!Array.isArray(files)) return { diffText: '', changedFiles: [] };
  const changedFiles = [];
  const sections = files.flatMap(file => {
    const filename = String(file?.filename || '').trim();
    if (!filename) return [];
    // Keep only files this pull request changes; base-branch changes merged into
    // the PR branch since the earlier head are not the author's work.
    if (onlyPaths && !onlyPaths.has(filename)) return [];
    changedFiles.push(filename);
    const previous = String(file?.previous_filename || filename).trim();
    const patch = typeof file?.patch === 'string' ? file.patch : '';
    return [`diff --git a/${previous} b/${filename}\n--- a/${previous}\n+++ b/${filename}\n${patch}`];
  });
  return { diffText: sections.join('\n'), changedFiles };
}

// GitHub compare API reader. Network failures are the caller's cue to fall
// back to a normal full review, so callers wrap this in try/catch.
export async function fetchCompareDiff(
  { owner, repo, base, head, token, onlyPaths = null },
  fetchImpl = fetch
) {
  const baseSha = String(base || '').trim();
  const headSha = String(head || '').trim();
  if (!owner || !repo || !COMPARE_SHA_RE.test(baseSha) || !COMPARE_SHA_RE.test(headSha)) {
    return { status: 'invalid', diffText: '', changedFiles: [] };
  }
  const res = await fetchImpl(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/compare/${baseSha}...${headSha}`,
    {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'ai-pr-reviewer/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    }
  );
  if (!res.ok) {
    try {
      await res.body?.cancel?.();
    } catch {
      // Keep the HTTP failure authoritative; only cleanup was attempted.
    }
    const error = new Error(`GitHub compare request failed (${res.status})`);
    error.status = res.status;
    throw error;
  }
  const data = await res.json();
  const status = String(data?.status || '').trim();
  const compared = status === 'ahead'
    ? compareFilesToDiff(data?.files, onlyPaths ? new Set(onlyPaths) : null)
    : { diffText: '', changedFiles: [] };
  return {
    status,
    diffText: compared.diffText,
    changedFiles: compared.changedFiles,
  };
}

const BASE_REVIEW_DEPENDENCY_RE = /^(?:\.github\/governance\/|governance\/(?:policy\.json|merge_gate\.py)|(?:docs\/|\.github\/)?CODEOWNERS$|AGENTS\.md$|CLAUDE\.md$|policy\.(?:schema|default)\.json$|\.github\/pull_request_template\.md$|\.github\/PULL_REQUEST_TEMPLATE\/|packages\/review-core\/|adapters\/cloudflare-workflow\/worker\.mjs$)/i;
const BASE_BUILD_MANIFEST_RE = /(?:^|\/)(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|npm-shrinkwrap\.json|pyproject\.toml|uv\.lock|poetry\.lock|Pipfile(?:\.lock)?|requirements(?:-[A-Za-z0-9_.-]+)?\.txt|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|Gemfile(?:\.lock)?|Package\.swift|Package\.resolved|Podfile(?:\.lock)?|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|libs\.versions\.toml|pom\.xml|tsconfig(?:\.[A-Za-z0-9_.-]+)?\.json)$/i;
const BASE_NON_CODE_PATH_RE = /^(?:\.github\/workflows\/|docs\/)|(?:\.(?:md|txt|rst))$/i;

function normalizedFilePaths(files) {
  const out = [];
  for (const f of Array.isArray(files) ? files : []) {
    for (const raw of [f?.filename, f?.previous_filename]) {
      const clean = String(raw || '').trim().replace(/^\.\//, '');
      if (clean) out.push(clean);
    }
  }
  return out;
}

function parentDirectory(filePath) {
  const idx = filePath.lastIndexOf('/');
  return idx > 0 ? filePath.slice(0, idx) : '.';
}

export function isBaseDriftRelevant({ baseCompare, prFiles } = {}) {
  if (!baseCompare || typeof baseCompare !== 'object') return true;
  if (String(baseCompare.status || '').trim().toLowerCase() !== 'ahead') return true;
  if (!Array.isArray(baseCompare.files) || baseCompare.files.length === 0 || baseCompare.files.length >= 300) return true;
  if (!Array.isArray(prFiles) || prFiles.length === 0) return true;

  const basePaths = normalizedFilePaths(baseCompare.files);
  const prPaths = normalizedFilePaths(prFiles);
  if (!basePaths.length || !prPaths.length) return true;

  const prPathSet = new Set(prPaths);
  for (const p of basePaths) {
    if (prPathSet.has(p)) return true;
    if (BASE_REVIEW_DEPENDENCY_RE.test(p)) return true;
    if (BASE_BUILD_MANIFEST_RE.test(p)) return true;
  }

  const prCodePaths = prPaths.filter(p => !BASE_NON_CODE_PATH_RE.test(p));
  if (prCodePaths.length > 0) {
    const prDirs = new Set(prCodePaths.map(parentDirectory));
    for (const p of basePaths) {
      if (BASE_NON_CODE_PATH_RE.test(p)) continue;
      if (prDirs.has(parentDirectory(p))) return true;
    }
  }
  return false;
}

export function evaluateBaseMergeCarryForward({
  previousReview,
  headSha = '',
  headCommit,
  baseSha = '',
  headCompare,
  baseCompare,
  headDiff = '',
  baseDiff = '',
  prFiles = [],
} = {}) {
  if (!previousReview?.headSha) return { carryForward: false, reason: 'no_previous_review' };
  if (headSha && previousReview.headSha === headSha) return { carryForward: false, reason: 'same_head' };
  if (previousReview.unresolvedFindings !== false) return { carryForward: false, reason: 'previous_unresolved' };
  if (String(previousReview.coverage || '').trim().toLowerCase() !== 'complete') {
    return { carryForward: false, reason: 'previous_partial' };
  }
  const hasBlockingFinding = (Array.isArray(previousReview.findings) ? previousReview.findings : [])
    .some(f => BLOCKING_SEVERITIES.has(String(f?.severity || 'medium').trim().toLowerCase()));
  if (hasBlockingFinding) return { carryForward: false, reason: 'previous_blocking_findings' };

  const parents = Array.isArray(headCommit?.parents) ? headCommit.parents.map(p => String(p?.sha || '').trim()) : [];
  if (parents.length !== 2 || parents[0] !== previousReview.headSha || !baseSha || parents[1] !== baseSha) {
    return { carryForward: false, reason: 'not_clean_base_merge' };
  }
  if (!headCompare || String(headCompare.status || '').trim().toLowerCase() !== 'ahead') {
    return { carryForward: false, reason: 'head_compare_not_ahead' };
  }
  if (!Array.isArray(headCompare.files) || headCompare.files.length === 0 || headCompare.files.length >= 300) {
    return { carryForward: false, reason: 'head_compare_invalid' };
  }
  if (isBaseDriftRelevant({ baseCompare, prFiles })) {
    return { carryForward: false, reason: 'base_drift_relevant' };
  }
  if (headCompare.files.length !== baseCompare.files.length) {
    return { carryForward: false, reason: 'merge_file_count_mismatch' };
  }

  // Evil-merge protection: every file changed between previousHead and newHead
  // must match the exact (status, sha, previous_filename) of baseCompare.files.
  const baseFileMap = new Map();
  for (const bf of baseCompare.files) {
    const name = String(bf?.filename || '').trim();
    if (!name || baseFileMap.has(name)) return { carryForward: false, reason: 'base_file_invalid' };
    baseFileMap.set(name, {
      status: String(bf?.status || '').trim(),
      sha: String(bf?.sha || '').trim(),
      previous: String(bf?.previous_filename || '').trim(),
    });
  }
  for (const hf of headCompare.files) {
    const name = String(hf?.filename || '').trim();
    const expected = baseFileMap.get(name);
    if (!expected) return { carryForward: false, reason: 'extra_merge_file' };
    if (String(hf?.status || '').trim() !== expected.status) return { carryForward: false, reason: 'merge_status_mismatch' };
    if (!expected.sha || String(hf?.sha || '').trim() !== expected.sha) return { carryForward: false, reason: 'merge_sha_mismatch' };
    if (String(hf?.previous_filename || '').trim() !== expected.previous) return { carryForward: false, reason: 'merge_rename_mismatch' };
  }
  // Full unified-diff equality guards file modes/types (e.g. symlink 120000 or
  // executable 100755 flips) that GitHub's JSON compare file objects omit.
  const normBaseDiff = String(baseDiff || '');
  const normHeadDiff = String(headDiff || '');
  if (!normBaseDiff || !normHeadDiff || normHeadDiff !== normBaseDiff) {
    return { carryForward: false, reason: 'merge_diff_mismatch' };
  }
  return {
    carryForward: true,
    fromHeadSha: previousReview.headSha,
    baseFilesCount: baseCompare.files.length,
  };
}

export async function fetchBaseMergeEvidence(
  { owner, repo, previousHeadSha, headSha, baseSha, token },
  fetchImpl = fetch
) {
  if (
    !owner || !repo ||
    !COMPARE_SHA_RE.test(String(previousHeadSha || '')) ||
    !COMPARE_SHA_RE.test(String(headSha || '')) ||
    !COMPARE_SHA_RE.test(String(baseSha || ''))
  ) {
    return null;
  }
  const baseHeaders = {
    Authorization: `Bearer ${token}`,
    'User-Agent': 'ai-pr-reviewer/1.0',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  const ghJson = async (path) => {
    const res = await fetchImpl(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}${path}`, {
      headers: { ...baseHeaders, Accept: 'application/vnd.github+json' },
    });
    if (!res.ok) return null;
    return res.json();
  };
  const ghDiff = async (path) => {
    const res = await fetchImpl(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}${path}`, {
      headers: { ...baseHeaders, Accept: 'application/vnd.github.diff' },
    });
    if (!res.ok) return '';
    const text = await res.text();
    return text.length <= 2_000_000 ? text : '';
  };
  const headCommit = await ghJson(`/commits/${headSha}`);
  const parents = Array.isArray(headCommit?.parents) ? headCommit.parents.map(p => String(p?.sha || '').trim()) : [];
  if (parents.length !== 2 || parents[0] !== previousHeadSha || parents[1] !== baseSha) {
    return { headCommit, headCompare: null, baseCompare: null, headDiff: '', baseDiff: '' };
  }
  const mergeBaseCmp = await ghJson(`/compare/${baseSha}...${previousHeadSha}`);
  const oldBaseSha = String(mergeBaseCmp?.merge_base_commit?.sha || '').trim();
  if (!COMPARE_SHA_RE.test(oldBaseSha)) {
    return { headCommit, headCompare: null, baseCompare: null, headDiff: '', baseDiff: '' };
  }
  const [baseCompare, headCompare, baseDiff, headDiff] = await Promise.all([
    ghJson(`/compare/${oldBaseSha}...${baseSha}`),
    ghJson(`/compare/${previousHeadSha}...${headSha}`),
    ghDiff(`/compare/${oldBaseSha}...${baseSha}`),
    ghDiff(`/compare/${previousHeadSha}...${headSha}`),
  ]);
  return { headCommit, headCompare, baseCompare, headDiff, baseDiff };
}

export function isReviewInProgressForHead(
  comments,
  headSha,
  { reviewerProviders = {} } = {}
) {
  if (isCodexRunningForHead(comments, headSha)) return true;
  const trusted = normalizedReviewerProviders(reviewerProviders);
  return comments.some(comment => {
    if (typeof comment.body !== 'string' || !comment.body.includes(headSha)) return false;
    const receipt = extractMarkerPayload(comment.body, 'ai-review-receipt:v1');
    const subscription = trustedSubscriptionProvider(comment?.user);
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    const claimed = String(receipt?.review?.provider || subscription || '').trim().toLowerCase();
    const trustedProvider = subscription === claimed || trusted.get(login)?.has(claimed);
    return Boolean(
      trustedProvider
      && receipt
      && receipt.review
      && receipt.review.commit_sha === headSha
      && receipt.review.status
      && receipt.review.status !== 'completed'
    );
  });
}

export function isCodexRunningForHead(comments, headSha) {
  return comments.some(c => {
    if (trustedSubscriptionProvider(c?.user) !== 'codex') return false;
    if (typeof c.body !== 'string' || !c.body.includes(headSha)) return false;
    const state = extractMarkerPayload(c.body, 'codex-review-state:v1');
    return Boolean(
      state
      && state.code_review
      && state.code_review.commit_sha === headSha
      && state.code_review.status !== 'completed'
    );
  });
}

export function isCodexQuotaComment(body, userLogin = '') {
  return /codex/i.test(userLogin) && typeof body === 'string' && QUOTA_PATTERN.test(body);
}

const TRUSTED_CODEX_LOGINS = new Set(['chatgpt-codex-connector[bot]', 'chatgpt-codex-connector']);
const TRUSTED_CLAUDE_LOGINS = new Set(['claude[bot]']);

function trustedSubscriptionProvider(user) {
  const login = String(user?.login || '').trim().toLowerCase();
  if (TRUSTED_CODEX_LOGINS.has(login)) return 'codex';
  if (TRUSTED_CLAUDE_LOGINS.has(login)) return 'claude';
  return null;
}

function singleProviderForLogin(login, providers) {
  const values = Array.isArray(providers) ? providers : [providers];
  const valid = [...new Set(
    values.map(value => String(value || '').trim().toLowerCase()).filter(Boolean)
  )];
  if (valid.length > 1) {
    throw new Error(
      `Reviewer login "${login}" maps to multiple providers (${valid.join(', ')}); `
      + 'each login must map to exactly one provider'
    );
  }
  return valid;
}

function normalizedReviewerProviders(reviewerProviders = {}) {
  const normalized = new Map();
  for (const [login, providers] of Object.entries(reviewerProviders || {})) {
    const key = String(login || '').trim().toLowerCase();
    const valid = singleProviderForLogin(key, providers);
    if (!key || !valid.length) continue;
    // Case variants of one login must not map to different providers.
    const prior = normalized.get(key);
    if (prior && !prior.has(valid[0])) {
      throw new Error(`Reviewer login "${key}" maps to multiple providers; each login must map to exactly one provider`);
    }
    normalized.set(key, new Set(valid));
  }
  return normalized;
}

function completedReceiptProvider(comment, headSha, reviewerProviders) {
  const login = String(comment?.user?.login || '').trim().toLowerCase();
  const body = typeof comment?.body === 'string' ? comment.body : '';
  if (!headSha || !body.includes(headSha)) return null;

  const subscription = trustedSubscriptionProvider(comment?.user);
  if (subscription === 'codex' && body.includes('codex-review-state:v1')) {
    const state = extractMarkerPayload(body, 'codex-review-state:v1');
    return state?.code_review?.commit_sha === headSha && state.code_review.status === 'completed'
      ? 'codex' : null;
  }

  const marker = body.includes('ai-review-receipt:v1')
    ? 'ai-review-receipt:v1'
    : body.includes('codex-review-receipt:v1') ? 'codex-review-receipt:v1' : null;
  if (!marker) return null;
  const receipt = extractMarkerPayload(body, marker);
  const review = receipt?.review;
  if (!review || review.commit_sha !== headSha
    || (review.status && review.status !== 'completed')) return null;

  if (subscription) {
    const claimed = String(review.provider || subscription).trim().toLowerCase();
    return claimed === subscription ? subscription : null;
  }

  const allowed = reviewerProviders.get(login);
  // Derive routing only from the verified bot's single configured mapping.
  if (review.provider === 'central' && comment.user.type === 'Bot' && allowed?.size === 1) {
    return [...allowed][0];
  }
  const claimed = String(review.provider || '').trim().toLowerCase();
  return allowed?.has(claimed) ? claimed : null;
}

function enabledSubscriptionSet({
  enabledSubscriptionProviders,
  codexEnabled,
  claudeEnabled,
} = {}) {
  let configuredSubscriptions = enabledSubscriptionProviders;
  if (configuredSubscriptions == null && (codexEnabled !== undefined || claudeEnabled !== undefined)) {
    configuredSubscriptions = [];
    if (codexEnabled === true) configuredSubscriptions.push('codex');
    if (claudeEnabled === true) configuredSubscriptions.push('claude');
  }
  return new Set(
    (configuredSubscriptions == null
      ? ['codex', 'claude']
      : typeof configuredSubscriptions === 'string'
        ? [configuredSubscriptions]
        : [...configuredSubscriptions])
      .map(value => String(value || '').trim().toLowerCase())
      .filter(Boolean)
  );
}

// Dispatch deduplicates completed work by the actual GitHub author. A blocking
// verdict also finishes that bot's work; only the merge gate can approve it.
export function collectBatchReviewers(comments, headSha, options = {}) {
  const trusted = normalizedReviewerProviders(options.reviewerProviders);
  const enabled = enabledSubscriptionSet(options);
  const latest = new Map();
  const attemptedReviewers = new Set();
  for (const comment of comments || []) {
    if (comment?.user?.type !== 'Bot' || typeof comment.body !== 'string') continue;
    const login = String(comment.user.login || '').trim().toLowerCase();
    const review = extractMarkerPayload(comment.body, 'ai-review-receipt:v1')?.review;
    if (!review || review.commit_sha !== headSha || !trusted.has(login)) continue;
    // A paid partial or fallback attempt prevents re-dispatch even though it
    // cannot satisfy quorum. A new head must be reviewed independently.
    const provider = completedReceiptProvider(comment, headSha, trusted);
    if (provider && trusted.get(login).has(provider) && review.status === 'completed') {
      attemptedReviewers.add(login);
    }
    const stamp = Date.parse(comment.updated_at || comment.created_at || '') || 0;
    const prior = latest.get(login);
    if (prior && (prior.stamp > stamp || (prior.stamp === stamp && prior.id > comment.id))) continue;
    const complete = trusted.get(login).has(provider)
      && (!['codex', 'claude'].includes(provider) || enabled.has(provider))
      && review.status === 'completed' && review.coverage === 'complete'
      && typeof review.unresolved_findings === 'boolean'
      && !review.dismissed_by && !review.dismissed_findings?.length && !review.skipped_assets?.length
      && Number.isSafeInteger(review.batch_count) && review.batch_count > 0
      && Array.isArray(review.batches) && review.batches.length === review.batch_count
      && review.batches.every(batch => typeof batch?.model === 'string' && batch.model.trim()
        && batch.coverage === 'complete' && batch.fallback === false
        && typeof batch.unresolved_findings === 'boolean');
    latest.set(login, { stamp, id: comment.id, complete });
  }
  return {
    existingReviewers: [...latest.keys()].filter(login => latest.get(login).complete),
    attemptedReviewers: [...attemptedReviewers],
  };
}

export function collectTrustedReviewProviders(
  comments = [],
  headSha = '',
  {
    reviewerProviders = {},
    enabledSubscriptionProviders,
    codexEnabled,
    claudeEnabled,
  } = {}
) {
  const trusted = normalizedReviewerProviders(reviewerProviders);
  const enabledSubscriptions = enabledSubscriptionSet({
    enabledSubscriptionProviders,
    codexEnabled,
    claudeEnabled,
  });

  const seenLogins = new Set();
  const providers = new Set();
  for (const comment of comments) {
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    if (!login || seenLogins.has(login)) continue;
    const provider = completedReceiptProvider(comment, headSha, trusted);
    if (!provider) continue;
    // Gate by the resolved provider label, not the built-in login, so a custom
    // App mapped to a subscription provider cannot bypass its disabled flag.
    if ((provider === 'codex' || provider === 'claude') && !enabledSubscriptions.has(provider)) continue;
    // One reviewer identity contributes at most one provider toward quorum.
    seenLogins.add(login);
    providers.add(provider);
  }
  return [...providers].sort();
}

export function reviewerProvidersFromEnv(env = {}) {
  const mapping = {};
  const raw = String(env.TRUSTED_REVIEWERS_JSON || '').trim();
  if (raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('Invalid TRUSTED_REVIEWERS_JSON');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Invalid TRUSTED_REVIEWERS_JSON');
    }
    for (const [login, providers] of Object.entries(parsed)) {
      const key = String(login || '').trim().toLowerCase();
      const values = Array.isArray(providers) ? providers : [providers];
      if (!key || !values.length || values.some(value => !String(value || '').trim())) {
        throw new Error('Invalid TRUSTED_REVIEWERS_JSON');
      }
      const single = singleProviderForLogin(key, values);
      if (mapping[key] && mapping[key][0] !== single[0]) {
        throw new Error(`Reviewer login "${key}" maps to multiple providers; each login must map to exactly one provider`);
      }
      mapping[key] = single;
    }
  }
  const selfLogin = String(env.REVIEWER_LOGIN || '').trim().toLowerCase();
  const selfProvider = String(env.AI_REVIEW_PROVIDER || 'deepseek').trim().toLowerCase();
  if (selfLogin) {
    const configured = mapping[selfLogin] || [];
    if (configured.length && configured[0] !== selfProvider) {
      throw new Error(
        `Reviewer login "${selfLogin}" maps to multiple providers (${configured[0]}, ${selfProvider}); `
        + 'each login must map to exactly one provider'
      );
    }
    mapping[selfLogin] = [selfProvider];
  }
  return mapping;
}

export function hasReceiptForHead(comments, headSha, options = {}) {
  return collectTrustedReviewProviders(comments, headSha, options).length > 0;
}

export function detectQuotaProviders(comments = [], { maxAgeMs = 30 * 60 * 1000, now = Date.now() } = {}) {
  const providers = new Set();
  for (const c of comments) {
    const provider = trustedSubscriptionProvider(c?.user);
    if (!provider) continue;
    const body = typeof c?.body === 'string' ? c.body : '';
    if (RECEIPT_MARKERS.some(m => body.includes(m))) continue;
    if (!QUOTA_PATTERN.test(body)) continue;
    const ts = Date.parse(c?.created_at || '');
    if (Number.isFinite(ts) && Number.isFinite(maxAgeMs) && now - ts > maxAgeMs) continue;
    providers.add(provider);
  }
  return [...providers];
}

export function detectActiveSubscriptionProviders(comments = [], headSha = '', { minTimestampByProvider = {} } = {}) {
  const providers = new Set();
  for (const c of comments) {
    const provider = trustedSubscriptionProvider(c?.user);
    if (!provider) continue;
    const body = typeof c?.body === 'string' ? c.body : '';
    if (!headSha || !body.includes(headSha)) continue;
    const minTs = minTimestampByProvider[provider] || 0;
    const ts = Date.parse(c?.updated_at || c?.created_at || '');
    if (minTs > 0 && (!Number.isFinite(ts) || ts <= minTs)) continue;
    if (provider === 'codex' && (body.includes('codex-review-state:v1') || body.includes('ai-review-receipt:v1'))) {
      providers.add('codex');
    }
    if (provider === 'claude' && body.includes('ai-review-receipt:v1')) {
      providers.add('claude');
    }
  }
  return [...providers];
}

export function isLowRiskRoutinePr({ headRef = '', title = '', files = [] } = {}) {
  if (ROUTINE_BRANCH_RE.test(headRef)) return true;
  if (/^chore\((?:governance|deps)\):\s*(?:bump|pin|sync)\b/i.test(title)) return true;
  if (files.length > 0 && files.every(f => DOC_ONLY_PATH_RE.test(f.filename || ''))) return true;
  return false;
}

export function isLowRiskAutomatedPr({ pr = {}, files = [], requiredProviders = 1 } = {}) {
  if (requiredProviders > 1) return false;
  const author = String(pr?.user?.login || '').trim().toLowerCase();
  if (AUTOMATED_BOT_LOGINS.has(author)) return true;
  return isLowRiskRoutinePr({
    headRef: pr?.head?.ref || '',
    title: pr?.title || '',
    files,
  });
}

const SKIP_FORBIDDEN_PATH_RE = /^(?:\.github\/|governance\/|docs\/|CODEOWNERS$)/i;
const SAFE_DEPENDENCY_FILE_RE = /(?:^|\/)(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|npm-shrinkwrap\.json|pyproject\.toml|uv\.lock|poetry\.lock|Pipfile(?:\.lock)?|requirements(?:-[A-Za-z0-9_.-]+)?\.txt|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|Gemfile(?:\.lock)?|Package\.swift|Package\.resolved|build\.gradle(?:\.kts)?|libs\.versions\.toml|pom\.xml|composer\.json|composer\.lock|pubspec\.yaml|pubspec\.lock)$/;
const STRICT_SINGLE_SEMVER_TITLE_RE = /^(?:(?:chore|build|deps)(?:\([^)]+\))?:\s*)?(?:bump|update)\s+[^\s]+(?:\s+requirement)?\s+from\s+v?(\d+)\.(\d+)(?:\.(\d+))?\s+to\s+v?(\d+)\.(\d+)(?:\.(\d+))?(?:\s+in\s+\S+)?\s*$/i;

function isSafeDependencyFilePath(path) {
  const clean = String(path || '').trim().replace(/^\.\//, '');
  if (!clean || SKIP_FORBIDDEN_PATH_RE.test(clean)) return false;
  return SAFE_DEPENDENCY_FILE_RE.test(clean);
}

/**
 * Strict fail-closed skip predicate for SKIP_LOW_RISK_BOT_PRS.
 * Never skips human/builder docs/*, markdown-only, or governance pin PRs
 * (which may still be required by PrGovernance when r0_paths is empty or by
 * private merge gates). Only skips single-dependency Dependabot upward
 * patch/minor updates (and 0.x patch-only) modifying dependency manifests or
 * lockfiles outside protected/docs dirs.
 */
export function shouldSkipLowRiskBotPr({ pr = {}, files = [], requiredProviders = 1 } = {}) {
  if (requiredProviders > 1) return false;
  const author = String(pr?.user?.login || '').trim().toLowerCase();
  if (author !== 'dependabot[bot]') return false;
  if (!Array.isArray(files) || files.length === 0) return false;
  for (const f of files) {
    if (f?.status !== 'modified') return false;
    if (!isSafeDependencyFilePath(f?.filename)) return false;
    if (f?.previous_filename) return false;
  }
  const title = String(pr?.title || '').trim();
  const m = STRICT_SINGLE_SEMVER_TITLE_RE.exec(title);
  if (!m) return false;
  const majorFrom = Number(m[1]);
  const minorFrom = Number(m[2]);
  const patchFrom = Number(m[3] || 0);
  const majorTo = Number(m[4]);
  const minorTo = Number(m[5]);
  const patchTo = Number(m[6] || 0);
  if (majorFrom !== majorTo) return false;
  if (majorFrom === 0 && minorFrom !== minorTo) return false;
  if (minorTo < minorFrom) return false;
  if (minorTo === minorFrom && patchTo <= patchFrom) return false;
  return true;
}

export function extractReferencedPaths(files, maxPaths = 3) {
  const changed = new Set(files.map(f => f.filename).filter(Boolean));
  const candidates = [];
  const seen = new Set();
  const addCandidate = (p) => {
    const clean = p.replace(/^\.\//, '').replace(/\/+/g, '/');
    if (!clean || changed.has(clean) || seen.has(clean)) return;
    seen.add(clean);
    candidates.push(clean);
  };

  for (const file of files) {
    const patch = file.patch || '';
    const dir = (file.filename || '').includes('/') ? file.filename.slice(0, file.filename.lastIndexOf('/')) : '';
    const pyMatches = patch.matchAll(/^[+-]\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+))/gm);
    for (const m of pyMatches) {
      const mod = (m[1] || m[2] || '').trim();
      if (!mod || mod.startsWith('.')) continue;
      const rel = `${mod.replace(/\./g, '/')}.py`;
      addCandidate(rel);
      addCandidate(`src/${rel}`);
    }
    const jsMatches = patch.matchAll(/^[+-].*?(?:from|require\()\s*['"](\.[^'"]+)['"]/gm);
    for (const m of jsMatches) {
      const target = m[1];
      if (!target) continue;
      const joined = dir ? `${dir}/${target}` : target;
      const normalized = joined.split('/').reduce((acc, part) => {
        if (part === '.' || part === '') return acc;
        if (part === '..') { acc.pop(); return acc; }
        acc.push(part);
        return acc;
      }, []).join('/');
      if (/\.(?:mjs|js|ts|tsx|jsx)$/.test(normalized)) {
        addCandidate(normalized);
      } else {
        addCandidate(`${normalized}.mjs`);
        addCandidate(`${normalized}.ts`);
        addCandidate(`${normalized}.js`);
      }
    }
    if (candidates.length >= maxPaths) break;
  }
  return candidates.slice(0, maxPaths);
}

function formatDiffSection(file) {
  return `\n### ${file.filename} (${file.status}, +${file.additions}/-${file.deletions})\n\`\`\`diff\n${file.patch}\n\`\`\`\n`;
}

// Default 80,000 chars (~20-25k tokens) leaves ample headroom for AGENTS.md,
// related files, and prompt framing within 128k+ context providers while
// keeping medium-sized PRs in a single cross-file batch.
export function buildReviewBatches(
  files,
  { maxChars = 80000, maxBatches = 10, maxAssetBytes = DEFAULT_MAX_STATIC_ASSET_BYTES } = {}
) {
  const batches = [];
  const allReviewableFiles = [];
  const skippedFiles = [];
  const skippedAssets = [];
  const assetFindings = [];
  let currentText = '';
  let currentFiles = [];
  let truncated = false;

  for (const file of files) {
    const filename = file.filename || '';
    // Lockfiles, fixtures, and generated asset bundles are intentionally excluded:
    // they must not mark coverage partial or consume the per-batch diff budget.
    if (SKIP_DIFF_PATH.test(filename) || GENERATED_ASSET_PATH.test(filename)) {
      skippedFiles.push({
        filename,
        status: file.status || 'modified',
        additions: file.additions ?? 0,
        deletions: file.deletions ?? 0,
      });
      continue;
    }

    // Static assets (SVG, raster images, icons, fonts) are checked deterministically
    // instead of consuming LLM diff budget or triggering partial coverage.
    const assetCheck = inspectStaticAsset(file, { maxAssetBytes });
    if (assetCheck.isAsset) {
      if (assetCheck.safe) {
        const entry = {
          filename,
          status: file.status || 'modified',
          additions: file.additions ?? 0,
          deletions: file.deletions ?? 0,
          kind: assetCheck.kind || 'static-asset',
        };
        skippedFiles.push(entry);
        skippedAssets.push(entry);
      } else if (assetCheck.finding) {
        assetFindings.push(assetCheck.finding);
      }
      continue;
    }

    const hasExplicitZeroCounts = file.additions === 0 && file.deletions === 0;
    const additions = file.additions ?? 0;
    const deletions = file.deletions ?? 0;
    let section;
    if (file.patch) {
      section = formatDiffSection(file);
      // A deleted file adds no code. When its deletion alone exceeds the batch budget,
      // list it instead of truncating, so a large removal does not make coverage partial.
      if (file.status === 'removed' && section.length > maxChars) {
        section = `\n### ${filename} (removed, +0/-${deletions})\n[deleted file; removed lines not shown]\n`;
      }
    } else {
      const header = `\n### ${filename} (${file.status}, +${additions}/-${deletions})\n`;
      if (file.status === 'removed' || hasExplicitZeroCounts) {
        // Renames, mode-only changes, and empty files legitimately have no diff.
        section = header;
      } else {
        // GitHub omits patches over its size limit; reviewers must still see that
        // the file changed, and the receipt must not claim complete coverage.
        truncated = true;
        section = `${header}[patch omitted by GitHub API]\n`;
      }
    }
    allReviewableFiles.push(file.filename);

    if (batches.length >= maxBatches) {
      truncated = true;
      continue;
    }

    if (section.length > maxChars) {
      truncated = true;
      if (currentText) {
        batches.push({ diffText: currentText, files: currentFiles });
        currentText = '';
        currentFiles = [];
      }
      if (batches.length >= maxBatches) continue;
      batches.push({ diffText: section.slice(0, maxChars), files: [file.filename] });
      continue;
    }

    if (currentText && currentText.length + section.length > maxChars) {
      batches.push({ diffText: currentText, files: currentFiles });
      currentText = '';
      currentFiles = [];
      if (batches.length >= maxBatches) {
        truncated = true;
        continue;
      }
    }

    currentText += section;
    currentFiles.push(file.filename);
  }

  if (currentText && batches.length < maxBatches) {
    batches.push({ diffText: currentText, files: currentFiles });
  } else if (currentText) {
    truncated = true;
  }

  return { batches, allReviewableFiles, skippedFiles, skippedAssets, assetFindings, truncated };
}

export function buildReviewDiff(files, maxChars = 60000, { maxAssetBytes = DEFAULT_MAX_STATIC_ASSET_BYTES } = {}) {
  const { batches, skippedFiles, skippedAssets, assetFindings, truncated } = buildReviewBatches(
    files,
    { maxChars, maxBatches: 1, maxAssetBytes }
  );
  const first = batches[0];
  return {
    diffText: first ? first.diffText : '',
    truncated,
    includedFiles: first ? first.files : [],
    skippedFiles,
    skippedAssets,
    assetFindings,
  };
}

export function shouldSkipPrState(pr, { allowDraft = false } = {}) {
  if (!pr || pr.state !== 'open') return true;
  if (pr.draft && !allowDraft) return true;
  return false;
}

export function shouldTriggerNow({ eventName, action, commentBody, mentionHandle }) {
  if (eventName === 'pull_request') {
    return ['opened', 'synchronize', 'reopened', 'ready_for_review'].includes(action);
  }
  if (eventName === 'issue_comment' && action === 'created') {
    if (mentionHandle && typeof commentBody === 'string' && commentBody.includes(mentionHandle)) return true;
    return false;
  }
  return false;
}

const PRIMARY_UNAVAILABLE_STATUS_RE = /<!--\s*ai-review-status:v1\s+(\{[\s\S]*?\})\s*-->/;
const HEX40_RE = /^[0-9a-f]{40}$/i;

export function parsePrimaryUnavailableStatus(body) {
  const match = PRIMARY_UNAVAILABLE_STATUS_RE.exec(String(body || ''));
  if (!match) return null;
  try {
    const parsed = JSON.parse(match[1]);
    if (parsed?.status !== 'primary_unavailable') return null;
    const provider = String(parsed?.provider || '').trim().toLowerCase();
    const commitSha = String(parsed?.commit_sha || '').trim().toLowerCase();
    const reason = String(parsed?.reason || '').trim().toLowerCase();
    if (!provider || !HEX40_RE.test(commitSha) || !reason) return null;
    return { status: 'primary_unavailable', provider, commitSha, reason };
  } catch {
    return null;
  }
}

export function hasPrimaryUnavailableForHead(
  comments = [],
  headSha = '',
  { reviewerProviders = {} } = {}
) {
  const targetSha = String(headSha || '').trim().toLowerCase();
  if (!HEX40_RE.test(targetSha)) return false;
  const trustedMap = new Map(
    Object.entries(reviewerProviders || {}).map(([login, providers]) => [
      String(login || '').trim().toLowerCase(),
      new Set((Array.isArray(providers) ? providers : []).map(p => String(p || '').trim().toLowerCase())),
    ])
  );
  for (const comment of Array.isArray(comments) ? comments : []) {
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    const allowedProviders = trustedMap.get(login);
    if (!allowedProviders || !allowedProviders.size) continue;
    const status = parsePrimaryUnavailableStatus(comment?.body || '');
    if (status && status.commitSha === targetSha && (allowedProviders.has(status.provider)
      || (status.provider === 'central' && comment?.user?.type === 'Bot'))) {
      return true;
    }
  }
  return false;
}

export function parseFallbackUnavailableStatus(body) {
  const match = PRIMARY_UNAVAILABLE_STATUS_RE.exec(String(body || ''));
  if (!match) return null;
  try {
    const parsed = JSON.parse(match[1]);
    if (parsed?.status !== 'fallback_unavailable') return null;
    const provider = String(parsed?.provider || '').trim().toLowerCase();
    const commitSha = String(parsed?.commit_sha || '').trim().toLowerCase();
    const reason = String(parsed?.reason || '').trim().toLowerCase();
    if (!provider || !HEX40_RE.test(commitSha) || !reason) return null;
    return { status: 'fallback_unavailable', provider, commitSha, reason };
  } catch {
    return null;
  }
}

export function hasFallbackUnavailableForHead(
  comments = [],
  headSha = '',
  { reviewerProviders = {} } = {}
) {
  const targetSha = String(headSha || '').trim().toLowerCase();
  if (!HEX40_RE.test(targetSha)) return false;
  const trustedMap = new Map(
    Object.entries(reviewerProviders || {}).map(([login, providers]) => [
      String(login || '').trim().toLowerCase(),
      new Set((Array.isArray(providers) ? providers : []).map(p => String(p || '').trim().toLowerCase())),
    ])
  );
  for (const comment of Array.isArray(comments) ? comments : []) {
    const login = String(comment?.user?.login || '').trim().toLowerCase();
    const allowedProviders = trustedMap.get(login);
    if (!allowedProviders || !allowedProviders.size) continue;
    const status = parseFallbackUnavailableStatus(comment?.body || '');
    if (status && status.commitSha === targetSha && (allowedProviders.has(status.provider)
      || (status.provider === 'central' && comment?.user?.type === 'Bot'))) {
      return true;
    }
  }
  return false;
}

export function planPullRequestWebhook({ eventName, payload, mentionHandle, fallbackWaitMinutes = 12 }) {
  const installationId = payload?.installation?.id;
  const owner = payload?.repository?.owner?.login;
  const repo = payload?.repository?.name;
  if (!installationId || !owner || !repo) {
    return { action: 'ignore', reason: 'Ignored' };
  }

  const defaultImmediate = Number(fallbackWaitMinutes ?? 12) === 0;

  if (eventName === 'pull_request' && shouldTriggerNow({ eventName, action: payload?.action })) {
    if (payload?.pull_request?.draft) {
      return { action: 'ignore', reason: 'Draft skipped' };
    }
    const prNumber = payload?.pull_request?.number;
    const headSha = payload?.pull_request?.head?.sha;
    if (!prNumber || !headSha) {
      return { action: 'ignore', reason: 'Missing PR head' };
    }
    const immediate = defaultImmediate || isLowRiskRoutinePr({
      headRef: payload?.pull_request?.head?.ref || '',
      title: payload?.pull_request?.title || '',
    });
    return {
      action: 'dispatch',
      source: 'pull_request',
      eventAction: payload?.action || '',
      owner,
      repo,
      installationId,
      prNumber,
      headSha,
      immediate,
      allowDraft: false,
    };
  }

  if (eventName === 'issue_comment' && payload?.action === 'created' && payload?.issue?.pull_request) {
    const body = payload?.comment?.body || '';
    const login = payload?.comment?.user?.login || '';
    // A review can quote a mention from the diff, even on a partial or fallback run.
    if (payload.comment?.user?.type === 'Bot' && body.startsWith('<!-- ai-review-receipt:v1 ')) {
      return { action: 'ignore', reason: 'Review receipt' };
    }
    const effectiveHandle = mentionHandle || '@ai-reviewer review';
    const dismiss = parseDismissCommand(body, { mentionHandle: effectiveHandle });
    if (dismiss) {
      return {
        action: 'fetch_and_dispatch',
        mode: 'dismiss',
        source: 'issue_comment',
        owner,
        repo,
        installationId,
        prNumber: payload.issue.number,
        commentId: payload?.comment?.id,
        immediate: true,
        forceProvider: false,
        allowDraft: true,
      };
    }
    const authorDismissRequests = parseAuthorDismissRequests(body);
    if (authorDismissRequests.length > 0) {
      return {
        action: 'fetch_and_dispatch',
        mode: 'verify_dismiss',
        source: 'issue_comment',
        owner,
        repo,
        installationId,
        prNumber: payload.issue.number,
        commentId: payload?.comment?.id,
        immediate: true,
        forceProvider: true,
        allowDraft: true,
      };
    }
    const mentioned = shouldTriggerNow({
      eventName,
      action: payload.action,
      commentBody: body,
      mentionHandle: effectiveHandle,
    });
    const primaryUnavailableSignal = Boolean(parsePrimaryUnavailableStatus(body));
    const claudeQuotaSignal = isSubscriptionQuotaOrErrorComment(body, login);
    if (!mentioned && !isCodexQuotaComment(body, login) && !claudeQuotaSignal && !primaryUnavailableSignal) {
      return { action: 'ignore', reason: 'Comment ignored' };
    }
    return {
      action: 'fetch_and_dispatch',
      source: 'issue_comment',
      owner,
      repo,
      installationId,
      prNumber: payload.issue.number,
      commentId: payload?.comment?.id,
      immediate: true,
      forceProvider: Boolean(mentioned),
      allowDraft: Boolean(mentioned),
    };
  }

  return { action: 'ignore', reason: 'Event ignored' };
}

