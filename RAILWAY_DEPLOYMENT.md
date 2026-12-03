# Deploying M&S Enterprises on Railway

This guide walks you through hosting your distribution system on **[Railway](https://railway.app/)** with a cloud PostgreSQL database and high availability.

---

## 🏗 Architecture on Railway

```text
┌────────────────────────────────────────────────────────┐
│                      Railway                           │
│                                                        │
│  ┌─────────────────────────┐   ┌────────────────────┐  │
│  │   Web Service           │   │  PostgreSQL DB     │  │
│  │   - Express API         │◄──┤  (Managed Database)│  │
│  │   - React Static Assets │   │  DATABASE_URL      │  │
│  └───────────┬─────────────┘   └────────────────────┘  │
└──────────────┼─────────────────────────────────────────┘
               │ (HTTPS)
               ▼
       Web Browser / Clients
```

The Express server automatically:
1. Serves the **React web frontend** from `dist/` on all standard routes.
2. Handles all **REST API requests** at `/api/...`.
3. Applies schema changes automatically at startup via `prisma db push`. Changes that only add things (new tables, new optional columns) are applied. A change that would delete data (dropping a column or table) is **refused**: the deploy fails and your data is untouched. See *Schema changes that would delete data* below.

---

## 🚀 Step-by-Step Deployment Guide

### Step 1: Your GitHub Repository is Ready
Your repository is already pushed and up-to-date:
- **Repo URL:** `https://github.com/K3SARA/M-S-Enterprises.git`
- `prepare-prisma.js` is automatically configured to detect Railway's PostgreSQL `DATABASE_URL` at runtime.

---

### Step 2: Create a Project on Railway

1. Go to **[Railway.app](https://railway.app/)** and sign in with your GitHub account.
2. Click **+ New Project**.
3. Select **Deploy from GitHub repo**.
4. Choose **`K3SARA/M-S-Enterprises`**.

---

### Step 3: Add PostgreSQL Database Service

1. On your Railway project canvas, click **+ New** (or press `Cmd/Ctrl + K`).
2. Select **Database** ➔ **Add PostgreSQL**.
3. Railway will provision a managed PostgreSQL database in a few seconds.

---

### Step 4: Link PostgreSQL to Your Web App Service

1. Click on your **Web Service** card (`M-S-Enterprises`).
2. Navigate to the **Variables** tab.
3. Click **+ Add Variable Reference**.
4. Select `DATABASE_URL` from the PostgreSQL service dropdown.
   *(Railway will link the internal variable reference, e.g. `${{Postgres.DATABASE_URL}}`)*.
5. Add a second variable: `AUTH_SECRET`, set to at least 32 random characters. It signs login tokens; without it, everyone has to log in again after every deploy. Generate one with:
   `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`
6. Railway will automatically trigger a redeploy.

---

### Step 5: Generate a Public Domain URL

1. In your Web Service settings on Railway, go to the **Settings** tab.
2. Scroll down to the **Networking** section.
3. Click **Generate Domain** (e.g. `ms-enterprises.up.railway.app`).
4. Wait for the deploy status to show **Active (Healthy)**.
5. Open your public URL in any browser!

---

## 🔑 First Login (Create the Administrator)
There are no default accounts or passwords. On a new, empty database the login page shows
**"Create the administrator account"**: enter your name, a username and a password (at least 8
characters). That account becomes the main administrator, and the setup form disappears for good.

> **Do this straight after the first deploy.** Until the administrator exists, anyone who opens
> the public URL could create it. Setup can only ever run while the database has no users.

---

## 🛠 Railway Configuration Details

- **Build Command**: `npm run build` *(compiles Vite React frontend and generates Prisma client)*
- **Start Command**: `npm start` *(pushes DB schema to PostgreSQL and launches Express server)*

## ⚠️ Schema changes that would delete data
If a deploy fails with `Use the --accept-data-loss flag to ignore the data loss warnings`, a code
change removed or renamed a column or table that still holds data. The server refuses to start
rather than delete it. To proceed:
1. **Download a backup** first (Settings → Backup & Restore → Export).
2. Either undo the schema change, or, if losing that data is intended, run once from your
   computer against the Railway database:
   `DATABASE_URL="<railway url>" npx prisma db push --accept-data-loss`
3. Redeploy.
- **Configuration File**: [`railway.json`](./railway.json) and [`Procfile`](./Procfile) are already pre-configured in the repository.
