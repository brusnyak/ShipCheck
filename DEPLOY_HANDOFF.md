# ShipCheck Production Deployment & Mac Handoff Guide

This project is pre-configured to run **zero-config locally** (built-in SQLite at `backend/data/shipcheck.db`) and **persistently in production** on **Render (Free Docker Web Service)** + **Neon (Free Non-Suspending PostgreSQL)** + **Firebase Auth (Google + GitHub)** + **Stripe**.

---

## 1. Local Mac Quick Start (Zero External DB Required)

```bash
npm install
npm run prisma:generate
npm run dev
```

- Opens on `http://localhost:3000`.
- When `DATABASE_URL` is unset, `backend/src/db/store.ts` automatically runs `SqliteStore` (`backend/data/shipcheck.db`) and seeds 4 demo accounts (`email.trader4u@gmail.com` on **Audit**, `demetro.by@gmail.com` on **Pro**, plus 2 showcase accounts), 7 projects, and 13 graded audits.
- Run tests and static readiness gate anytime:
  ```bash
  npm test
  npm run check:ship
  npm run lint
  ```

---

## 2. Database: Neon Free PostgreSQL (No 7-Day Suspension)

Unlike Supabase free tier (which pauses idle projects after 7 days), **Neon Free Tier** scales to zero cleanly and wakes automatically on the first request, with a built-in **Tables** GUI to view/edit rows.

1. Create a free project at **neon.tech** and copy the pooled/direct `DATABASE_URL` (`postgresql://...?sslmode=require`).
2. Add `DATABASE_URL` to your host's environment variables (or `.env` locally to test Postgres).
3. On startup (`Dockerfile.backend`), the server automatically runs `npx prisma db push --schema=backend/prisma/schema.prisma --skip-generate`, switches `store.ts` to `PrismaStore`, and seeds the initial accounts/projects/audits if the `User` table is empty.

---

## 3. Firebase Auth: Enable GitHub + Authorized Domains

Google Sign-In is already active for Firebase project `gen-lang-client-0600500508`. To enable **GitHub Sign-In** and live production domains:

1. **GitHub OAuth App:**
   - Open GitHub → **Settings → Developer settings → OAuth Apps → New OAuth App**.
   - **Authorization callback URL:** Copy the callback URL shown in Firebase Console → Authentication → Sign-in method → GitHub (typically `https://gen-lang-client-0600500508.firebaseapp.com/__/auth/handler`).
   - Copy the generated **Client ID** and **Client Secret**.
2. **Firebase Console:**
   - Go to **Authentication → Sign-in method → Add new provider → GitHub**, enable it, and paste the **Client ID** and **Client Secret**.
   - Go to **Authentication → Settings → Authorized domains** and add your production hostname (e.g. `shipcheck.onrender.com` or custom domain).

---

## 4. Stripe Setup (Checkout, Billing Portal & Webhooks)

1. Create two recurring monthly prices in Stripe Dashboard (Start in **Test mode** first):
   - **Base** ($19/month) → copy Price ID (`price_...`) into `STRIPE_PRICE_BASE_MONTHLY`
   - **Pro** ($49/month) → copy Price ID (`price_...`) into `STRIPE_PRICE_PRO_MONTHLY`
2. Copy your Stripe secret key (`sk_test_...` or `sk_live_...`) into `STRIPE_SECRET_KEY`.
3. Enable the **Customer Billing Portal** in Stripe Dashboard → Settings → Billing → Customer portal so the **Stripe Billing Portal** button on `/account` and `/pricing` works.
4. Add a Stripe Webhook endpoint pointing to:
   ```text
   https://<your-domain>/api/billing/webhook
   ```
   Subscribe to events:
   - `checkout.session.completed`
   - `customer.subscription.created`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`
   - `invoice.payment_failed`
   Copy the Signing Secret (`whsec_...`) into `STRIPE_WEBHOOK_SECRET`.

---

## 5. Free Production Hosting on Render (Docker + Playwright Chromium)

`render.yaml` and `Dockerfile.backend` are ready out of the box (Docker is recommended over Vercel serverless because ShipCheck runs headless Playwright Chromium and an async scan queue).

1. Push this repo to `github.com/brusnyak/shipcheck`.
2. In **Render Dashboard → New → Blueprint** (or **New → Web Service** from GitHub repo), select this repository (`render.yaml` is detected automatically with `plan: free`).
3. Set the required secret environment variables in Render:
   - `DATABASE_URL` = your Neon Postgres connection string
   - `APP_URL` = `https://<your-render-service>.onrender.com`
   - `CORS_ORIGIN` = `https://<your-render-service>.onrender.com`
   - `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_BASE_MONTHLY`, `STRIPE_PRICE_PRO_MONTHLY`
4. Verify `/api/health` returns `{"ok":true,"service":"shipcheck","database":"postgres",...}`.

---

## 6. Job Showcase Checklist

- Set `ENABLE_DEMO_FIXTURE=true` (default in `render.yaml`) so interviewers can click **Try Sample Broken Site** on `/` without signing in and see a live Grade F scan + Markdown bug report.
- Link directly to a pre-seeded Grade A report (`/reports/dm96console`) or Grade F PR gate (`/reports/dm46prgate`) in your portfolio/resume.
- Add your production URL in GitHub repo description and `README.md`.
