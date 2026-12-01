import Stripe from 'stripe';
import { PlanTier, SubscriptionStatus } from '../types.ts';

let cachedStripe: Stripe | null = null;
let cachedKey: string | undefined;

export function getStripeSecretKey(): string {
  return process.env.STRIPE_SECRET_KEY?.trim() || '';
}

export function getStripeWebhookSecret(): string {
  return process.env.STRIPE_WEBHOOK_SECRET?.trim() || '';
}

export function getPriceIdForTier(tier: PlanTier): string {
  if (tier === PlanTier.BASE) {
    return process.env.STRIPE_PRICE_BASE_MONTHLY?.trim() || '';
  }
  if (tier === PlanTier.PRO) {
    return process.env.STRIPE_PRICE_PRO_MONTHLY?.trim() || '';
  }
  return '';
}

export function resolveTierFromPriceId(priceId?: string | null): PlanTier | null {
  if (!priceId) return null;
  const baseId = process.env.STRIPE_PRICE_BASE_MONTHLY?.trim();
  const proId = process.env.STRIPE_PRICE_PRO_MONTHLY?.trim();
  if (proId && priceId === proId) return PlanTier.PRO;
  if (baseId && priceId === baseId) return PlanTier.BASE;
  return null;
}

export function isStripeCheckoutConfigured(): boolean {
  return Boolean(
    getStripeSecretKey() &&
      (getPriceIdForTier(PlanTier.BASE) || getPriceIdForTier(PlanTier.PRO))
  );
}

export function getStripeClient(): Stripe {
  const key = getStripeSecretKey();
  if (!key) {
    throw new Error('STRIPE_SECRET_KEY is not configured.');
  }
  if (!cachedStripe || cachedKey !== key) {
    cachedStripe = new Stripe(key);
    cachedKey = key;
  }
  return cachedStripe;
}

export function mapStripeSubscriptionStatus(status: Stripe.Subscription.Status): SubscriptionStatus {
  switch (status) {
    case 'active':
      return SubscriptionStatus.ACTIVE;
    case 'trialing':
      return SubscriptionStatus.TRIALING;
    case 'past_due':
    case 'unpaid':
      return SubscriptionStatus.PAST_DUE;
    case 'canceled':
    case 'incomplete_expired':
      return SubscriptionStatus.CANCELED;
    default:
      return SubscriptionStatus.NONE;
  }
}

export function extractSubscriptionPeriodEnd(subscription: Stripe.Subscription): string | null {
  const subAny = subscription as unknown as {
    current_period_end?: number;
    items?: { data?: Array<{ current_period_end?: number }> };
  };
  const unixSec = subAny.current_period_end ?? subAny.items?.data?.[0]?.current_period_end;
  if (typeof unixSec === 'number' && Number.isFinite(unixSec)) {
    return new Date(unixSec * 1000).toISOString();
  }
  return null;
}
