// A quota notice is never evidence. On recovery, start the standard review
// from scratch so the normal head, trust and duplicate checks all run again.
export function quotaPause(payload, attempts, pr, now) {
  if (payload.recovery || payload.allowDraft || payload.forceProvider || payload.mode !== 'review'
      || !Array.isArray(attempts) || !attempts.length || pr?.draft !== false
      || !Number.isSafeInteger(pr.base?.repo?.id) || !pr.base.ref) return null;
  if (!attempts.every(a => a.reason === 'quota_exhausted')) return null;
  return { repoId: pr.base.repo.id, base: pr.base.ref, since: now, providers: attempts.map(a => a.provider) };
}

export function matchesTarget(pr, target) {
  return pr?.base?.repo?.id === target.repoId && pr.base.ref === target.base;
}

export async function resumeReview({ step, payload, pause, health, current, create }) {
  const { owner, repo, installationId, prNumber, headSha } = payload;
  // Bounded to 49 hours, inside the coordinator's default 72-hour wait.
  // Only read saved health. Never probe a model with a billable request.
  for (const minutes of [15, 45, 120, 240, 360, 720, 1440]) {
    await step.sleep('wait-for-health-' + minutes, minutes + ' minutes');
    const ready = await step.do('check-health-' + minutes, async () => {
      const { persistent, configured, providers } = await health();
      return persistent && configured.some(name => pause.providers.includes(name)
        && providers[name]?.state === 'up' && providers[name].updatedAt > pause.since);
    });
    if (!ready) continue;
    return step.do('resume-current-review', async () => {
      const pr = await current();
      if (pr?.state !== 'open' || pr.draft !== false || pr.head?.sha !== headSha || !matchesTarget(pr, pause))
        return { status:'skipped', reason:'target_changed' };
      const recovery = {repoId:pause.repoId, base:pause.base};
      const id = 'resume-' + pause.repoId + '-' + prNumber + '-' + headSha;
      try {
        await create({id, params:{owner, repo, installationId, prNumber, headSha, mode:'review', recovery}});
      } catch (err) {
        if (/already exists/i.test(String(err?.message))) return {status:'already_queued'};
        throw err;
      }
      return {status:'queued'};
    });
  }
  return {status:'recovery_expired'};
}
