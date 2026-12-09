// EXAMPLE ONLY -- copy-paste documentation, not part of the kruger-chain package API.
// Shows exactly where the audit calls go in functions/api/auth/delete.js of the golfaura repo. Keep your own deletion code
// (it is the part that actually erases data); add only the lines marked AUDIT.
//
// Order that matters:
//   1. Authenticate; cancel the Stripe subscription (record the cancellation WHILE the user key still exists).
//   2. Delete the user's data (swing videos, analyses, cloud backup, coach history, usage counters, invite redemptions, profile).
//   3. shredUser: records the unencrypted receipt { schemaVersion, pseudoId, categories }, THEN destroys the user's key.
// The receipt lists only categories you really deleted in step 2. If the audit service is down, the user's data is still
// deleted; the shred (receipt + key destruction) is parked in KV and retried.

import { getAudit } from '../../_lib/audit.js'; // AUDIT (functions/_lib/audit.js: see workers-bindings.example.js)

const CATEGORIES = ['auth_link', 'billing_link', 'cloud_backup', 'coach_history', 'invite_redemptions', 'profile', 'swing_analyses', 'swing_videos', 'usage_counters'];

export async function onRequestPost(context) {
  const { request, env } = context; // pass the whole context on: waitUntil must be called as context.waitUntil(...)
  const user = await requireSession(request, env); // existing code: returns { id, ... } or throws a 401 Response
  const audit = await getAudit(env); // AUDIT

  const canceled = await cancelStripeSubscription(env, user); // existing code: null when the user had no subscription
  if (canceled && audit) {
    // AUDIT: awaited on purpose. It must land before the key is destroyed; failures are caught and never block the deletion.
    await audit.recordSafely(context, 'billing.subscription_canceled', user.id, {
      stripeEventId: canceled.eventId, plan: canceled.plan, effective: 'immediate', cancelReason: 'account_deleted',
    }, { id: await audit.entryId('billing.subscription_canceled', 'delete', user.id) });
  }

  await deleteAllUserData(env, user.id); // existing code: R2/KV/D1 deletion, returns once everything is gone

  let receipt = null;
  if (audit) {
    const pseudoId = await audit.pseudonymize(user.id); // AUDIT
    try {
      const res = await audit.shredUser({ userId: user.id, categories: CATEGORIES, receiptId: await audit.entryId('account.deleted', user.id, String(user.createdAt)) }); // AUDIT
      receipt = { pseudoId: res.pseudoId, entryId: res.receipt.id, entryHash: res.receipt.entryHash };
    } catch (e) {
      // AUDIT: audit service down. Park the job (pseudoId + categories only, no personal data) and retry from a later request.
      // The user key is still in KV until the retry succeeds, so the encrypted history stays readable until then. Keep that window short.
      await env.AUDIT_KV.put(`shredq:${pseudoId}`, JSON.stringify({ pseudoId, categories: CATEGORIES }), { expirationTtl: 30 * 24 * 3600 });
      console.error('audit shred deferred', e && e.name, e && e.code);
    }
  }

  // existing code: clear the session cookie. AUDIT: hand the user their receipt (pseudoId + ledger entry id) to keep.
  // A third party can later check it with `kruger proof` / `kruger verify-proof` (see docs/GOLFAURA.md); the entry becomes
  // provable once the server has sealed it (auto-seal interval), so show it as "recorded" rather than "provable" at first.
  return Response.json({ deleted: true, receipt }, { headers: { 'set-cookie': clearSessionCookie() } });
}

// Retry for deferred shreds (call from a busy endpoint via ctx.waitUntil, or from a small cron Worker):
export async function retryDeferredShreds(env, audit) {
  const { keys } = await env.AUDIT_KV.list({ prefix: 'shredq:', limit: 20 });
  for (const { name } of keys) {
    const job = JSON.parse(await env.AUDIT_KV.get(name));
    try {
      await audit.shredUser({ pseudoId: job.pseudoId, categories: job.categories }); // pseudoId given: no userId needed
      await env.AUDIT_KV.delete(name);
    } catch { /* still down: try again next time */ }
  }
}
