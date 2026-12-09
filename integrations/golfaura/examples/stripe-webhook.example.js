// EXAMPLE ONLY -- copy-paste documentation, not part of the kruger-chain package API.
// Shows exactly where the audit calls go in functions/api/billing/webhook.js of the golfaura repo. Your existing signature
// verification, entitlement updates and helper names will differ: keep your code, add only the lines marked AUDIT.
//
// Rules this example follows:
//  1. The business logic (verify signature, update the entitlement in KV) runs FIRST and is unchanged.
//  2. Audit calls are fire-and-forget through recordSafely: they cannot delay or fail the response Stripe sees.
//  3. The ledger entry id is derived from the Stripe event id, so Stripe redelivering a webhook never creates a second entry.
//  4. Only whitelisted fields are passed, never the Stripe object, the customer id, the email or the card.

import { getAudit, maybeDrain } from '../../_lib/audit.js'; // AUDIT  (functions/_lib/audit.js: see workers-bindings.example.js)

// Your own mapping from a Stripe price id to a plan name the audit schema knows ('pro_monthly' | 'pro_yearly').
const planOf = (env, priceId) => (priceId === env.STRIPE_PRICE_YEARLY ? 'pro_yearly' : priceId === env.STRIPE_PRICE_MONTHLY ? 'pro_monthly' : null);

export async function onRequestPost(context) {
  const { request, env } = context; // pass the whole context on: waitUntil must be called as context.waitUntil(...)
  const raw = await request.text();
  const event = await verifyStripeSignature(raw, request.headers.get('stripe-signature'), env.STRIPE_WEBHOOK_SECRET); // existing code
  const obj = event.data.object;

  // existing code: resolve the GolfAura user for this event (client_reference_id / metadata.uid / customer mapping)
  const userId = await lookupUserId(env, obj);

  const audit = await getAudit(env); // AUDIT (null when audit is not configured: every call below is then skipped)

  switch (event.type) {
    case 'checkout.session.completed': {
      await grantPro(env, userId, obj); // existing code: entitlement change happens before auditing
      const plan = planOf(env, obj.metadata && obj.metadata.price_id) || 'pro_monthly';
      audit && audit.recordSafely(context, 'billing.checkout_completed', userId, { // AUDIT
        stripeEventId: event.id, plan, amountCents: obj.amount_total, currency: obj.currency,
      }, { id: await audit.entryId('billing.checkout_completed', event.id) });
      break;
    }
    case 'customer.subscription.updated': {
      const { from, to } = await applyPlanChange(env, userId, obj, event.data.previous_attributes); // existing code
      audit && audit.recordSafely(context, 'billing.subscription_changed', userId, { // AUDIT
        stripeEventId: event.id, fromPlan: from, toPlan: to, reason: to === 'free' ? 'downgrade' : 'other',
      }, { id: await audit.entryId('billing.subscription_changed', event.id) });
      break;
    }
    case 'customer.subscription.deleted': {
      const plan = await revokePro(env, userId, obj); // existing code
      audit && audit.recordSafely(context, 'billing.subscription_canceled', userId, { // AUDIT
        stripeEventId: event.id, plan, effective: 'immediate', cancelReason: obj.cancellation_details && obj.cancellation_details.reason === 'payment_failed' ? 'payment_failed' : 'user_requested',
      }, { id: await audit.entryId('billing.subscription_canceled', event.id) });
      break;
    }
    case 'invoice.payment_failed': {
      await markPastDue(env, userId, obj); // existing code
      audit && audit.recordSafely(context, 'billing.payment_failed', userId, { // AUDIT
        stripeEventId: event.id, plan: planOf(env, obj.lines.data[0].price.id) || 'pro_monthly',
        amountCents: obj.amount_due, currency: obj.currency, attempt: obj.attempt_count, willRetry: obj.next_payment_attempt !== null,
      }, { id: await audit.entryId('billing.payment_failed', event.id) });
      break;
    }
    default:
      break;
  }

  maybeDrain(audit, context); // AUDIT optional: retry queued events from KV (Pages Functions have no cron)
  return new Response('ok', { status: 200 }); // existing code: Stripe always gets its answer, whatever the audit service is doing
}
