import { logger } from './logger';

import compression from 'compression';
import cors from 'cors';
import express, { type Express } from 'express';
import helmet from 'helmet';
import { createApiRouter } from './routes/api.ts';
import { handleStripeWebhook } from './routes/billing.ts';

export function createApp(): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(compression());
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'", 'https://apis.google.com', 'https://js.stripe.com'],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com'],
          imgSrc: ["'self'", 'data:', 'https:'],
          connectSrc: [
            "'self'",
            'https://*.googleapis.com',
            'https://*.firebaseapp.com',
            'https://api.stripe.com',
            'ws:',
            'wss:',
          ],
          frameSrc: [
            "'self'",
            'https://*.firebaseapp.com',
            'https://checkout.stripe.com',
            'https://billing.stripe.com',
          ],
        },
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
    })
  );

  const allowedOrigin = process.env.CORS_ORIGIN;
  app.use(
    cors({
      origin: allowedOrigin ? allowedOrigin.split(',').map((o) => o.trim()) : true,
      credentials: false,
    })
  );

  // Raw body required strictly on Stripe webhook route for signature verification
  app.post(
    '/api/billing/webhook',
    express.raw({ type: 'application/json', limit: '512kb' }),
    handleStripeWebhook
  );

  app.use(express.json({ limit: '256kb' }));
  app.use('/api', createApiRouter());

  return app;
}
