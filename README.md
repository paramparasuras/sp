# SURAS PARAMPARA — Secure Organic Storefront

Full-stack, zero-dependency (Node.js 24 + built-in `node:sqlite`) e-commerce storefront styled with the **Suras Parampara** logo and vermilion red (`#E53927`) / turmeric yellow (`#FFF001`) color theme.

## Key Features
- **Unified Login (`#/login`)**: Single sign-in page for both normal customers and administrators. Role is verified server-side; signing in as an admin unlocks the protected **Admin Console** (`#/admin`).
- **Full Payment Gateway**:
  - **UPI** (ID validation + QR preview)
  - **Credit/Debit Card** (Luhn validation, expiry check, masked storage — full card numbers and CVVs are **never** stored)
  - **NetBanking** & **Wallets**
  - **Cash on Delivery (COD)**
  - **HMAC-SHA256** payment signature verification (`crypto.timingSafeEqual`) before marking any order `paid`.
  - Ready for live **Razorpay** via `.env` (`PAYMENT_PROVIDER=razorpay`, `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`).
- **Role-Protected Admin Console (`#/admin`)**: Overview, Orders workflow (Pack / Ship / Deliver / Cancel + auto-restock), Payment Gateway Ledger + Refund, Product Create/Edit (Price/MRP/Stock), Reviews moderation, Customers list, Security Audit Log, Live Branding/Theme Editor, Settings, and JSON Backup Export.
- **Storefront UX**: Hero carousel, marquee, tabbed picks, concern filters, searchable/filterable catalog, product detail pages with pack-size variants and verified-purchase reviews, slide-over cart drawer, wishlist, server-validated coupons (`KHAPLI12`, `FIRST200`, `HARVEST10`, `MEMBER18`), and printable GST invoices.

## Security Architecture
- **Password Hashing**: `crypto.scryptSync` with per-user 16-byte random salt + `crypto.timingSafeEqual`.
- **Sessions**: 256-bit cryptographically random tokens stored **SHA-256 hashed** in SQLite, sent as `HttpOnly; SameSite=Lax` cookies (`Secure` on HTTPS/production).
- **CSRF Protection**: Session-bound `X-CSRF-Token` verification + `Origin` header validation on all mutating requests.
- **Strict CSP**: `script-src 'self'` with zero inline scripts or inline `onclick` handlers, plus `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.
- **RBAC & Anti-Privilege-Escalation**: Signup always assigns `role = 'user'`; `/api/admin/*` strictly returns `401`/`403` on the server.
- **Authoritative Server Pricing & Atomic Stock**: Totals, coupons, GST, shipping, and inventory decrements run inside SQLite `BEGIN IMMEDIATE` transactions.
- **IDOR Prevention**: Orders and invoices verify ownership (`user_id`) unless the requester is an `admin`.
- **Rate Limiting**: Sliding-window limits on login, registration, reviews, orders, and payments.
- **No Hardcoded Admin Passwords**: On first startup, a strong random admin password is generated and printed **once** to the console (or configured via `ADMIN_EMAIL` / `ADMIN_PASSWORD` in `.env`).

## Run Locally
```powershell
cd c:\Users\rajbh\Downloads\earth-harvest-secure
node server.js
```
Open `http://127.0.0.1:3000` in your browser.

On first launch, check the terminal output for the generated initial **Admin Email & Password**, then sign in at the **normal login page** (`#/login`).

## Create or Promote an Admin via CLI
```powershell
node scripts/create-admin.js admin@example.com YourStrongPass123 "Owner Name"
```
