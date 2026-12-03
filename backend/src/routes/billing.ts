import { logger } from '../logger';

import { Router, type Request, type Response } from 'express';
import Stripe from 'stripe';
import { z } from 'zod';
import { store } from '../db/store.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';
import { listPlans } from '../plans.ts';
import {
  extractSubscriptionPeriodEnd,
  getPriceIdForTier,
  getStripeClient,
  getStripeWebhookSecret,
  isStripeCheckoutConfigured,
  mapStripeSubscriptionStatus,
  resolveTierFromPriceId,
} from '../services/stripe.ts';
import { PlanTier, SubscriptionStatus } from '../types.ts';

const checkoutSchema = z.object({
  tier: z.enum([PlanTier.BASE, PlanTier.PRO]),
});

function resolveAppOrigin(req: Request): string {
  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && /^https?:\/\//i.test(envUrl) && !envUrl.includes('localhost')) {
    return envUrl.replace(/\/+$/, '');
  }
  const rawHost = String(req.get('x-forwarded-host') || req.get('host') || 'localhost:3000')
    .replace(/[^a-zA-Z0-9.:_-]/g, '');
  const protoHeader = String(req.get('x-forwarded-proto') || req.protocol || 'https')
    .split(',')[0]
    .trim();
  const isLocal = rawHost.startsWith('localhost') || rawHost.startsWith('127.0.0.1');
  const proto = protoHeader === 'http' && isLocal ? 'http' : 'https';
  return `${proto}://${rawHost}`;
}

export async function handleStripeWebhook(req: Request, res: Response): Promise<void> {
  const webhookSecret = getStripeWebhookSecret();
  if (!webhookSecret) {
    res.status(503).json({ error: 'STRIPE_WEBHOOK_SECRET is not configured.' });
    return;
  }

  const sigHeader = req.headers['stripe-signature'];
  const signature = Array.isArray(sigHeader) ? sigHeader[0] : sigHeader;
  if (!signature) {
    res.status(400).json({ error: 'Missing Stripe signature header.' });
    return;
  }

  let event: Stripe.Event;
  try {
    const stripe = getStripeClient();
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body ?? {}));
    event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid Stripe webhook signature.';
    res.status(400).json({ error: msg });
    return;
  }

  const isNew = await store.recordStripeEventIfNew(event.id, event.type);
  if (!isNew) {
    res.json({ received: true, duplicate: true });
    return;
  }

  try {
    switch (event.type) {
      case 'checkout.session.completed': {
        const session = event.data.object as Stripe.Checkout.Session;
        const uid = session.client_reference_id || session.metadata?.uid || null;
        const customerId = typeof session.customer === 'string' ? session.customer : session.customer?.id ?? null;
        const subscriptionId =
          typeof session.subscription === 'string' ? session.subscription : session.subscription?.id ?? null;
        const targetTierRaw = session.metadata?.targetTier;
        const targetTier =
          targetTierRaw === PlanTier.PRO
            ? PlanTier.PRO
            : targetTierRaw === PlanTier.BASE
              ? PlanTier.BASE
              : null;

        let targetUser = uid ? await store.getUserByUid(uid) : null;
        if (!targetUser && session.customer_details?.email) {
          targetUser = await store.getUserByEmail(session.customer_details.email);
        }
        if (!targetUser && customerId) {
          targetUser = await store.getUserByStripeCustomerId(customerId);
        }

        if (targetUser) {
          let periodEnd: string | null = null;
          let status = SubscriptionStatus.ACTIVE;
          let resolvedTier = targetTier ?? targetUser.plan;

          if (subscriptionId) {
            try {
              const stripe = getStripeClient();
              const sub = await stripe.subscriptions.retrieve(subscriptionId);
              status = mapStripeSubscriptionStatus(sub.status);
              periodEnd = extractSubscriptionPeriodEnd(sub);
              const priceId = sub.items.data[0]?.price?.id;
              resolvedTier = resolveTierFromPriceId(priceId) ?? resolvedTier;
            } catch {
              // Fall back to session metadata if subscription fetch is unavailable in test mocks
            }
          }

          await store.updateUserBilling(targetUser.uid, {
            plan: resolvedTier,
            subscriptionStatus: status,
            stripeCustomerId: customerId ?? targetUser.stripeCustomerId,
            stripeSubscriptionId: subscriptionId ?? targetUser.stripeSubscriptionId,
            currentPeriodEnd: periodEnd,
          });
        }
        break;
      }

      case 'customer.subscription.created':
      case 'customer.subscription.updated': {
        const sub = event.data.object as Stripe.Subscription;
        const customerId = typeof sub.customer === 'string' ? sub.customer : sub.customer.id;
        const user =
          (sub.metadata?.uid ? await store.getUserByUid(sub.metadata.uid) : null) ??
          (await store.getUserByStripeCustomerId(customerId));

        if (user) {
          const priceId = sub.items.data[0]?.price?.id;
          const mappedTier =
            resolveTierFromPriceId(priceId) ??
            (sub.metadata?.targetTier === PlanTier.PRO
              ? PlanTier.PRO
              : sub.metadata?.targetTier === PlanTier.BASE
                ? PlanTier.BASE
                : user.plan);
          const mappedStatus = mapStripeSubscriptionStatus(sub.status);

          await store.updateUserBilling(user.uid, {
            plan: mappedStatus === SubscriptionStatus.CANCELED ? PlanTier.AUDIT : mappedTier,
            subscriptionStatus: mappedStatus,
            stripeCustomerId: customerId,
            stripeSubscriptionId: sub.id,
            currentPeriodEnd: extractSubscriptionPeriodEnd(sub),
          });
        }
        break;
      }

      case 'customer.subscription.deleted': {
        const sub = event.data.object as Stripe.Subscription;
        const customerId = typeof sub.customer === 'string' ? sub.customer : sub.customer.id;
        const user = await store.getUserByStripeCustomerId(customerId);
        if (user) {
          await store.updateUserBilling(user.uid, {
            plan: PlanTier.AUDIT,
            subscriptionStatus: SubscriptionStatus.CANCELED,
            stripeSubscriptionId: null,
            currentPeriodEnd: null,
          });
        }
        break;
      }

      case 'invoice.payment_failed': {
        const invoice = event.data.object as Stripe.Invoice;
        const customerId =
          typeof invoice.customer === 'string' ? invoice.customer : invoice.customer?.id ?? null;
        if (customerId) {
          const user = await store.getUserByStripeCustomerId(customerId);
          if (user) {
            await store.updateUserBilling(user.uid, {
              subscriptionStatus: SubscriptionStatus.PAST_DUE,
            });
          }
        }
        break;
      }

      default:
        break;
    }

    res.json({ received: true });
  } catch (err) {
    logger.error('Stripe webhook handler error:', { error: String(err) });
    res.status(500).json({ error: 'Failed to process Stripe webhook event.' });
  }
}

export function createBillingRouter(): Router {
  const router = Router();

  router.get('/plans', (_req: Request, res: Response) => {
    res.json({
      plans: listPlans(),
      stripeConfigured: isStripeCheckoutConfigured(),
      priceIdsConfigured: {
        BASE: Boolean(getPriceIdForTier(PlanTier.BASE)),
        PRO: Boolean(getPriceIdForTier(PlanTier.PRO)),
      },
    });
  });

  router.post('/checkout', requireAuth, async (req: AuthRequest, res: Response) => {
    const parsed = checkoutSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Choose either Base or Pro plan to subscribe.' });
      return;
    }

    const { tier } = parsed.data;
    const priceId = getPriceIdForTier(tier);
    if (!isStripeCheckoutConfigured() || !priceId) {
      res.status(503).json({
        error:
          'Stripe billing keys are not configured on this server yet. Add STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_BASE_MONTHLY, and STRIPE_PRICE_PRO_MONTHLY in your environment.',
        code: 'STRIPE_NOT_CONFIGURED',
      });
      return;
    }

    const userRecord = await store.upsertAuthenticatedUser({
      uid: req.user!.uid,
      email: req.user!.email || `${req.user!.uid}@shipcheck.local`,
      displayName: req.user!.name,
      emailVerified: req.user!.email_verified,
    });

    try {
      const stripe = getStripeClient();
      const origin = resolveAppOrigin(req);

      let customerId = userRecord.stripeCustomerId;
      // Ignore synthetic seed customer IDs when talking to live/test Stripe API
      if (!customerId || customerId.startsWith('cus_seed_')) {
        const customer = await stripe.customers.create({
          email: userRecord.email,
          name: userRecord.displayName,
          metadata: { uid: userRecord.uid },
        });
        customerId = customer.id;
        await store.updateUserBilling(userRecord.uid, { stripeCustomerId: customerId });
      }

      const session = await stripe.checkout.sessions.create({
        mode: 'subscription',
        customer: customerId,
        client_reference_id: userRecord.uid,
        line_items: [{ price: priceId, quantity: 1 }],
        allow_promotion_codes: true,
        subscription_data: {
          metadata: {
            uid: userRecord.uid,
            targetTier: tier,
          },
        },
        metadata: {
          uid: userRecord.uid,
          email: userRecord.email,
          targetTier: tier,
        },
        success_url: `${origin}/pricing?checkout=success&tier=${tier}`,
        cancel_url: `${origin}/pricing?checkout=canceled`,
      });

      res.json({ url: session.url, sessionId: session.id });
    } catch (err) {
      logger.error('Stripe checkout session error:', { error: String(err) });
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to start Stripe Checkout session.',
      });
    }
  });

  router.post('/portal', requireAuth, async (req: AuthRequest, res: Response) => {
    if (!isStripeCheckoutConfigured()) {
      res.status(503).json({
        error: 'Stripe billing keys are not configured on this server yet.',
        code: 'STRIPE_NOT_CONFIGURED',
      });
      return;
    }

    const userRecord = await store.upsertAuthenticatedUser({
      uid: req.user!.uid,
      email: req.user!.email || `${req.user!.uid}@shipcheck.local`,
      displayName: req.user!.name,
      emailVerified: req.user!.email_verified,
    });

    if (!userRecord.stripeCustomerId || userRecord.stripeCustomerId.startsWith('cus_seed_')) {
      res.status(400).json({
        error: 'No active Stripe customer found for this account yet. Subscribe to Base or Pro first.',
      });
      return;
    }

    try {
      const stripe = getStripeClient();
      const origin = resolveAppOrigin(req);
      const portalSession = await stripe.billingPortal.sessions.create({
        customer: userRecord.stripeCustomerId,
        return_url: `${origin}/pricing`,
      });
      res.json({ url: portalSession.url });
    } catch (err) {
      logger.error('Stripe billing portal error:', { error: String(err) });
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to open Stripe Customer Portal.',
      });
    }
  });

  return router;
}
