// EXAMPLE ONLY -- copy-paste documentation, not part of the kruger-chain package API.
// Shows exactly where the audit calls go in functions/api/ai.js of the golfaura repo (the AI coach endpoint with per-plan
// usage limits and slot refunds). Keep your own limit logic; add only the lines marked AUDIT.
//
// What is recorded: feature, plan and outcome (ok | refunded | denied), nothing about the swing, the prompt or the answer.
// Volume: one entry per coach run. The kruger server's default per-actor budget is 60 appends per minute: raise --rate-actor
// (see docs/GOLFAURA.md) or the audit calls will start returning 429 under load (they are retried, then queued).

import { getAudit } from '../_lib/audit.js'; // AUDIT (functions/_lib/audit.js: see workers-bindings.example.js)

export async function onRequestPost(context) {
  const { request, env } = context; // pass the whole context on: waitUntil must be called as context.waitUntil(...)
  const user = await requireSession(request, env); // existing code
  const { feature, input } = await request.json(); // existing code: `feature` must be a short identifier such as 'swing_analysis'
  const audit = await getAudit(env); // AUDIT
  const runId = crypto.randomUUID(); // AUDIT: one id per run; (runId + outcome) gives each outcome its own stable ledger entry id
  const plan = await planOf(env, user); // existing code: 'free' | 'pro_monthly' | 'pro_yearly'

  const slot = await takeCoachSlot(env, user, plan); // existing code: per-plan usage limit
  if (!slot.ok) {
    audit && audit.recordSafely(context, 'ai.coach_run', user.id, { // AUDIT
      feature, plan, outcome: 'denied', reason: slot.reason === 'plan' ? 'plan_required' : 'limit_reached',
    }, { id: await audit.entryId('ai.coach_run', runId, 'denied') });
    return Response.json({ error: slot.reason }, { status: slot.reason === 'plan' ? 402 : 429 }); // existing code
  }

  try {
    const answer = await runCoachModel(env, user, feature, input); // existing code
    audit && audit.recordSafely(context, 'ai.coach_run', user.id, { feature, plan, outcome: 'ok' }, { id: await audit.entryId('ai.coach_run', runId, 'ok') }); // AUDIT
    return Response.json(answer);
  } catch (err) {
    await refundCoachSlot(env, user, slot); // existing code
    audit && audit.recordSafely(context, 'ai.coach_run', user.id, { // AUDIT: the refund is the trust-relevant fact
      feature, plan, outcome: 'refunded', reason: 'upstream_error',
    }, { id: await audit.entryId('ai.coach_run', runId, 'refunded') });
    return Response.json({ error: 'coach_unavailable' }, { status: 502 }); // existing code
  }
}
