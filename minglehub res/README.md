# MingleHub Premium Dating — Starter

A responsive multi-page dating platform starter with member registration/login, profile discovery, premium-gated messaging, administrator dashboard, PayPal Checkout integration points, and Safaricom Daraja STK Push integration points.

## Run locally
1. Install Node.js 18 or newer.
2. Extract this folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and change the admin password and session secret.
5. Run `npm start`.
6. Open `http://localhost:3000`.

## First administrator login
The first run creates the admin account from `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`. Open `/login.html`, sign in, then visit `/admin.html`. Change the default password before deployment.

## Payment setup — important
- PayPal: create a PayPal Business account and a REST app in the PayPal Developer dashboard. Put the Client ID and Secret in `.env`. Test with Sandbox first. PayPal Checkout can show card funding when enabled and eligible; a card payment is not simply redirected to an email address.
- M-Pesa: register for Safaricom Daraja API credentials, set the shortcode, passkey and a publicly reachable HTTPS callback URL. Use Sandbox first. Configure `MPESA_AMOUNT_KES` to the KES price you choose for the USD 4.99 membership. Exchange rates and fees change, so do not assume a fixed conversion.
- Manual payment details are displayed on the pricing page: M-Pesa +254796614422 and PayPal email minglehub2507@gmail.com. These details are payment instructions only; manual transfers must be verified before activation.
- The M-Pesa callback endpoint is a starter implementation. Before going live, validate callback authenticity, reconcile transaction IDs and amounts, add idempotency protection, and monitor failed callbacks. Never activate subscriptions from unverified client-side claims.

## Before public launch
This is a functional starter, not a production-audited service. Add HTTPS, a persistent session store, CSRF protection, email verification, password reset, profile photo upload/storage, moderation/report/block tools, privacy policy, terms, age/identity safeguards, backups, logging, and security testing. Add a verified M-Pesa callback workflow and PayPal webhook reconciliation. Restrict admin access with a strong unique password and consider 2FA.

## Pages
- `/` home
- `/register.html` registration
- `/login.html` member/admin login
- `/discover.html` member discovery
- `/dashboard.html` member profile and account
- `/messages.html` premium messaging
- `/pricing.html` subscription and payment
- `/admin.html` administrator dashboard

The first version uses a clean responsive layout and a light/dark theme toggle. Profile photos are currently provided by URL; implement secure uploads before launch.
