# Likhon Auth

**Likhon Auth** is a complete, self-hosted, 100% free KeyAuth-style authentication and licensing platform built with **Python (FastAPI)** and **SQLAlchemy**.

It includes a modern dark-mode **Web Admin Dashboard**, multi-application support, license key generation (`LIKHON-XXXX-XXXX`), bcrypt user authentication, HWID locking, IP/HWID blacklisting, server-side variables, Discord webhook alerts, and zero-cost cloud deployment configs for **Render / Koyeb** + **Supabase / Neon PostgreSQL**.

---

## Features

- **Multi-Application Management**: Create and manage multiple apps, each with its own `app_name`, `owner_id`, auto-generated `secret_key`, and `version` (with force-update check & optional download URL).
- **License Keys (`LIKHON-XXXX-XXXX`)**: Bulk-generate keys bound to subscription tiers, custom durations (days or `0` for Lifetime), optional notes, and full status tracking (`unused`, `used`, `banned`, `expired`).
- **User Accounts**: Register with a license key, log in with username/password (bcrypt hashed), automatic HWID binding, IP tracking, and expiration dates.
- **License-Only Login**: Allow clients to authenticate directly with a license key + HWID (`/api/client/license`).
- **Subscription Tiers**: Auto-seeded with `Default`, `VIP`, and `Lifetime` per app, plus custom tiers.
- **Security & Controls**:
  - Ban / Unban users or license keys with reasons.
  - Reset HWID for any user or license key.
  - Blacklist specific HWIDs or IP addresses per app.
  - Global and per-user server-side variables (fetched only after authentication).
  - Optional per-app **Discord Webhook** alerts for logins, registrations, and failed/invalid attempts.
- **Free Lifetime Hosting Ready**: Runs locally on SQLite with zero setup, or switches seamlessly to free PostgreSQL (**Neon** or **Supabase**) via `DATABASE_URL`.

---

## Project Structure

```text
likhon auth/
├── app/
│   ├── config.py          # Environment configuration
│   ├── database.py        # SQLAlchemy engine (SQLite & PostgreSQL)
│   ├── models.py          # Database tables
│   ├── schemas.py         # Pydantic request/response models
│   ├── security.py        # bcrypt, key generator, HMAC admin auth, IP helper
│   ├── webhooks.py        # Async Discord webhook notifier
│   └── routers/
│       ├── client.py      # /api/client/* endpoints
│       └── admin.py       # /api/admin/* endpoints
├── static/
│   └── admin.html         # Built-in Tailwind KeyAuth-style Admin Dashboard (/admin)
├── examples/
│   └── client_example.py  # Python Client SDK example
├── main.py                # FastAPI entrypoint
├── requirements.txt
├── render.yaml            # 1-click Render Blueprint
├── Procfile               # Koyeb / Render process file
└── .env.example
```

---

## Quick Start (Local Testing with SQLite)

1. **Install dependencies**:
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # macOS / Linux:
   source venv/bin/activate

   pip install -r requirements.txt
   ```

2. **Create `.env` file** (copy from `.env.example`):
   ```env
   DATABASE_URL=sqlite:///./likhon_auth.db
   ADMIN_SECRET=my-super-secret-admin-password
   ```

3. **Run the server**:
   ```bash
   uvicorn main:app --reload
   ```

4. **Open the Admin Dashboard**:
   - Dashboard UI: `http://127.0.0.1:8000/admin` (visiting `/` redirects automatically)
   - Interactive Swagger API Docs: `http://127.0.0.1:8000/docs`
   - Health Check: `http://127.0.0.1:8000/health`

Sign in to the dashboard using your `ADMIN_SECRET`, create your first application, and generate license keys.

---

## Step-by-Step: Free Cloud PostgreSQL Database (Neon or Supabase)

SQLite files on free cloud hosts are ephemeral (they reset on redeploy). For **permanent, 100% free** storage, connect a free PostgreSQL database from **Neon** or **Supabase**.

### Option A: Neon (Recommended — Free Forever Tier)

1. Go to [https://neon.tech](https://neon.tech) and create a free account.
2. Click **Create Project**, choose a name (e.g., `likhon-auth`), and select the region closest to your users.
3. On the project dashboard, click **Connection Details** and copy the **Connection string** (choose **Pooled connection**). It looks like:
   ```text
   postgresql://neondb_owner:PASSWORD@ep-xxxx-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require
   ```
4. Save this string — you will paste it into `DATABASE_URL` when deploying to Render or Koyeb.

### Option B: Supabase (Free Tier)

1. Go to [https://supabase.com](https://supabase.com) and create a free account.
2. Click **New Project**, give it a name (`likhon-auth`), and set a strong database password.
3. Wait ~1 minute for the project to provision, then click **Connect** (top bar) -> **ORMs / Connection String** -> **Transaction pooler** (IPv4 compatible).
4. Copy the URI and replace `[YOUR-PASSWORD]` with your database password:
   ```text
   postgresql://postgres.xxxx:YOUR-PASSWORD@aws-0-region.pooler.supabase.com:6543/postgres
   ```
5. Save this string as your `DATABASE_URL`.

> **Note**: Likhon Auth automatically creates all database tables on startup (`init_db()`), so no manual SQL migrations are required.

---

## Step-by-Step: 100% Free Deployment to Render

1. Push this project folder to a **GitHub** repository (private or public).
2. Go to [https://render.com](https://render.com) and sign in with GitHub.
3. **Option 1 — Blueprint (Fastest, uses `render.yaml`)**:
   - Click **New +** -> **Blueprint**.
   - Select your `likhon-auth` repository.
   - Render detects `render.yaml` automatically.
   - When prompted for `DATABASE_URL`, paste your **Neon** or **Supabase** PostgreSQL connection string.
   - Click **Apply** (`ADMIN_SECRET` is auto-generated, or you can edit it under **Environment**).
4. **Option 2 — Manual Web Service**:
   - Click **New +** -> **Web Service** and select your repository.
   - **Runtime**: `Python 3`
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Instance Type**: `Free`
   - Add **Environment Variables**:
     - `DATABASE_URL` = your Neon/Supabase PostgreSQL URL
     - `ADMIN_SECRET` = a strong secret password you choose
   - Click **Create Web Service**.
5. Once live (e.g., `https://likhon-auth.onrender.com`), open it in your browser and sign in with your `ADMIN_SECRET`.

### Deploying to Koyeb (Alternative 100% Free Host)

1. Push this repository to GitHub and sign in to [https://app.koyeb.com](https://app.koyeb.com).
2. Click **Create Service** -> **Web Service** -> **GitHub**, and select your repo.
3. Koyeb automatically reads `Procfile` (`web: uvicorn main:app --host 0.0.0.0 --port $PORT`).
4. Choose the **Free** instance type and set environment variables `DATABASE_URL` and `ADMIN_SECRET`.
5. Click **Deploy**.

---

## API Reference

### Client API (`/api/client/*`)

All Client API endpoints accept JSON and return:
```json
{
  "success": true,
  "message": "Human-readable status message",
  "info": {}
}
```

| Endpoint | Method | Purpose | Required Fields |
| :--- | :--- | :--- | :--- |
| `/api/client/init` | `POST` | Start session & verify app version | `app_name`, `owner_id`, `secret_key`, `version` |
| `/api/client/register` | `POST` | Register user with a license key | `session_id`, `username`, `password`, `license_key`, `hwid` |
| `/api/client/login` | `POST` | Log in with username & password | `session_id`, `username`, `password`, `hwid` |
| `/api/client/license` | `POST` | License-only login / activation | `session_id`, `license_key`, `hwid` |
| `/api/client/var` | `POST` | Fetch global or per-user variable (post-login) | `session_id`, `var_name` (optional or `"*"` for all) |

### Admin API (`/api/admin/*`)

Authenticate by passing either:
- Header `X-Admin-Secret: <ADMIN_SECRET>`
- Header `Authorization: Bearer <token from POST /api/admin/login>`

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/api/admin/login` | `POST` | Exchange `ADMIN_SECRET` for a signed Bearer token |
| `/api/admin/stats` | `GET` | Global platform metrics |
| `/api/admin/apps` | `GET`, `POST` | List or create applications |
| `/api/admin/apps/{app_id}` | `PATCH`, `DELETE` | Update settings/webhook/version or delete app |
| `/api/admin/apps/{app_id}/regenerate-secret` | `POST` | Rotate app `secret_key` |
| `/api/admin/apps/{app_id}/subscriptions` | `GET`, `POST` | List or add subscription tiers |
| `/api/admin/apps/{app_id}/licenses` | `GET`, `POST` | List or bulk-generate `LIKHON-XXXX-XXXX` keys |
| `/api/admin/licenses/{id}/ban` & `/unban` | `POST` | Ban or unban a license key |
| `/api/admin/licenses/{id}/reset-hwid` | `POST` | Reset license HWID lock |
| `/api/admin/apps/{app_id}/users` | `GET` | List registered users |
| `/api/admin/users/{id}` | `PATCH`, `DELETE` | Extend expiry, set lifetime, change tier/password, or delete |
| `/api/admin/users/{id}/ban` & `/unban` | `POST` | Ban or unban a user |
| `/api/admin/users/{id}/reset-hwid` | `POST` | Reset user HWID lock |
| `/api/admin/apps/{app_id}/blacklist` | `GET`, `POST` | View or add blacklisted HWID / IP |
| `/api/admin/apps/{app_id}/variables` | `GET`, `POST` | List or upsert global / per-user variables |
| `/api/admin/apps/{app_id}/logs` | `GET` | View recent activity & invalid-attempt logs |

---

## Testing with the Python Client SDK

See [examples/client_example.py](examples/client_example.py) for a ready-to-use client implementation demonstrating `init`, `register`, `login`, `license_login`, and `get_var`.
