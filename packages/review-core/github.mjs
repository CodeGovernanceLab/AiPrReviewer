// Minimal GitHub REST API client using fetch (Web Standard).
import { isStaleHeadBeforePost } from './policy.mjs';

const API_BASE = 'https://api.github.com';

async function ghFetch(path, token, options = {}, fetchImpl = fetch) {
  const res = await fetchImpl(`${API_BASE}${path}`, {
    ...options,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'User-Agent': 'ai-pr-reviewer/1.0',
      'X-GitHub-Api-Version': '2022-11-28',
      ...(options.headers || {}),
    },
  });
  if (!res.ok) {
    try {
      await res.body?.cancel?.();
    } catch {
      // Ignore cleanup failures; the HTTP status remains the authoritative error.
    }
    const error = new Error(`GitHub API request failed (${res.status})`);
    error.status = res.status;
    throw error;
  }
  return res.json();
}

async function ghFetchAllPages(path, token, { maxPages = 30 } = {}, fetchImpl = fetch) {
  const items = [];
  const separator = path.includes('?') ? '&' : '?';
  for (let page = 1; page <= maxPages; page++) {
    const batch = await ghFetch(`${path}${separator}per_page=100&page=${page}`, token, {}, fetchImpl);
    if (!Array.isArray(batch)) throw new Error(`GitHub API ${path} returned a non-array page`);
    items.push(...batch);
    if (batch.length < 100) return items;
  }
  throw new Error(`GitHub API ${path} exceeded the safe pagination limit`);
}

export async function getInstallationToken(appJwt, installationId, fetchImpl = fetch) {
  const data = await ghFetch(
    `/app/installations/${installationId}/access_tokens`,
    appJwt,
    { method: 'POST' },
    fetchImpl
  );
  return data.token;
}

function decodeBase64Utf8(b64) {
  const bin = atob(String(b64 || '').replace(/\n/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function validatedRepoFilePath(filePath) {
  if (typeof filePath !== 'string' || !filePath || filePath.startsWith('/')
    || filePath.includes('\\') || /[?#\u0000-\u001f\u007f]/.test(filePath)
    || filePath.split('/').some(segment => !segment || segment === '.' || segment === '..')) {
    throw new Error('Invalid repository file path');
  }
  return filePath;
}

export async function fetchRepoFile(
  owner,
  repo,
  filePath,
  ref,
  token,
  fetchImpl = fetch,
  { allowUnavailableContent = false } = {}
) {
  let safePath;
  try {
    safePath = validatedRepoFilePath(filePath);
  } catch (error) {
    if (allowUnavailableContent) return '';
    throw error;
  }
  try {
    const encodedPath = safePath.split('/').map(encodeURIComponent).join('/');
    const doc = await ghFetch(
      `/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
      token,
      {},
      fetchImpl
    );
    if (doc?.type === 'file' && doc.encoding === 'base64' && typeof doc.content === 'string') {
      return decodeBase64Utf8(doc.content);
    }
    if (allowUnavailableContent && (
      Array.isArray(doc)
      || doc?.type === 'symlink'
      || doc?.type === 'submodule'
      || (doc?.type === 'file' && doc.encoding === 'none')
    )) return '';
    throw new Error('GitHub contents API returned no file content');
  } catch (error) {
    if (error?.status === 404) {
      const root = await ghFetch(
        `/repos/${owner}/${repo}/contents?ref=${encodeURIComponent(ref)}`,
        token,
        {},
        fetchImpl
      );
      if (Array.isArray(root)) return '';
      throw new Error('GitHub contents API returned an invalid repository root');
    }
    throw error;
  }
}

export async function fetchPrHead(owner, repo, prNumber, token, fetchImpl = fetch) {
  return ghFetch(`/repos/${owner}/${repo}/pulls/${prNumber}`, token, {}, fetchImpl);
}

export async function fetchPrCheckRuns(owner, repo, ref, token, fetchImpl = fetch) {
  const data = await ghFetch(
    `/repos/${owner}/${repo}/commits/${encodeURIComponent(ref)}/check-runs?per_page=100`,
    token,
    {},
    fetchImpl
  );
  return Array.isArray(data?.check_runs) ? data.check_runs : [];
}

export async function fetchPrContext(owner, repo, prNumber, token, fetchImpl = fetch, relatedPaths = []) {
  const pr = await ghFetch(`/repos/${owner}/${repo}/pulls/${prNumber}`, token, {}, fetchImpl);
  const files = await ghFetchAllPages(`/repos/${owner}/${repo}/pulls/${prNumber}/files`, token, {}, fetchImpl);
  if (!Number.isSafeInteger(pr.changed_files) || files.length !== pr.changed_files) {
    throw new Error(`Incomplete pull request file list: expected ${pr.changed_files}, got ${files.length}`);
  }
  const comments = await ghFetchAllPages(
    `/repos/${owner}/${repo}/issues/${prNumber}/comments`,
    token,
    { maxPages: 20 },
    fetchImpl
  );
  const agentsMd = await fetchRepoFile(owner, repo, 'AGENTS.md', pr.base.ref, token, fetchImpl);
  const relatedFiles = [];
  for (const relPath of relatedPaths.slice(0, 3)) {
    const content = await fetchRepoFile(
      owner,
      repo,
      relPath,
      pr.head.sha,
      token,
      fetchImpl,
      { allowUnavailableContent: true }
    );
    if (content) relatedFiles.push({ path: relPath, content });
  }
  return { pr, files, comments, agentsMd, relatedFiles };
}

export async function postPrComment(owner, repo, prNumber, body, token, fetchImpl = fetch) {
  return ghFetch(
    `/repos/${owner}/${repo}/issues/${prNumber}/comments`,
    token,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body }),
    },
    fetchImpl
  );
}

export async function postPrCommentIfHeadCurrent({
  owner,
  repo,
  prNumber,
  expectedHeadSha,
  body,
  token,
  allowDraft = true,
  fetchImpl = fetch,
}) {
  const latestPr = await fetchPrHead(owner, repo, prNumber, token, fetchImpl);
  if (isStaleHeadBeforePost(latestPr, expectedHeadSha, { allowDraft })) {
    return { posted: false, reason: 'stale_head' };
  }
  const comment = await postPrComment(owner, repo, prNumber, body, token, fetchImpl);
  return { posted: true, comment };
}

