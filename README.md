# Security Warden

**Autonomous Agentic AI-Powered In-Line Proxy File Monitoring & Threat Mitigation Platform**

Security Warden is a full-stack, human-in-the-loop cybersecurity gateway sitting between `SRC` and `DEST`. It intercepts file transfers via `/api/proxy/ingest`, computes SHA-256 hashes, cross-checks tiered threat intelligence, runs non-executing static and behavioral heuristics, classifies threats using Groq Agentic AI (`llama-3.3-70b-versatile`) with a mandatory deterministic rule-based fallback, quarantines suspicious payloads outside the web root, and enforces password-verified human decisions before executing firewall blocks or file releases.

---

## Key Security & Architectural Features

- **Strict Role-Based Access Control (RBAC):** Two non-switchable roles (`ADMIN` and `SECURITY_ANALYST`). Self-registration strictly provisions `SECURITY_ANALYST`. Every backend endpoint enforces JWT verification, token revocation checking (`revoked_tokens`), and role authorization independently of React route guards.
- **5-Stage Autonomous Detection Pipeline:**
  1. **Ingestion & SHA-256:** Validates file size/extension, strips path traversal, computes 64-char SHA-256.
  2. **Tiered Hash Lookup:** Checks `known_good_hashes` (auto-deliver) and `known_bad_hashes` (seeded with the harmless EICAR test signature; never executed).
  3. **Static Heuristics (0–100):** Shannon entropy (`> 7.2` flagged, never conclusive alone), magic-byte validation (e.g., MZ/ELF disguised as PDF/TXT), and static code/obfuscation pattern matching.
  4. **Behavioral Heuristics (0–100):** Non-executing static behavioral emulation (C2 URLs, persistence, encryption indicators, credential paths) clearly separated from observed network transfer metadata (rolling 60-second transfer bursts `> 5/min`, `00:00–05:00 UTC` transfers).
  5. **Agentic AI Classification:** Groq `llama-3.3-70b-versatile` structured JSON output validated against Pydantic schemas and a maintained MITRE ATT&CK catalog, with reproducible deterministic fallback when `GROQ_API_KEY` is unset.
- **Human-in-the-Loop Password Gates:** Analysts must verify their current password via bcrypt to `APPROVE` (block SRC IP + purge quarantined file), `REJECT` (whitelist SHA-256 + deliver to `DEST`), or `POSTPONE` (hold in quarantine). Admins verify their password to create/delete analysts or soft-unblock IPs (preserving audit rows).
- **Session Revocation:** `POST /api/auth/logout` records the token's `jti` in SQLite `revoked_tokens`, immediately invalidating the JWT on the backend.

---

## Demonstration Seeded Credentials

> **IMPORTANT SECURITY NOTICE:** The credentials below are seeded **solely for local/demo evaluation** when no Admin account exists yet. Rotate `ADMIN_EMAIL` and `ADMIN_INITIAL_PASSWORD` in environment variables before any production deployment, and never expose admin credentials in client bundles.

- **Seeded Admin Name:** `Alex`
- **Seeded Admin Email:** `alex@securitywarden.io` (override via `ADMIN_EMAIL`)
- **Seeded Admin Password:** `Admin@123` (override via `ADMIN_INITIAL_PASSWORD`)

---

## Local Development Setup

### 1. Environment Configuration
```bash
cp .env.example .env
```
Set a strong random `JWT_SECRET_KEY` in `.env`. Leaving `GROQ_API_KEY` empty runs Security Warden cleanly in deterministic fallback mode.

### 2. Backend Setup (FastAPI)
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn api.index:app --reload --port 8000
```

### 3. Frontend Setup (React + Vite)
```bash
npm install
npm run dev
```
Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:8000`.

### 4. Running Tests & Production Build Check
```bash
pytest -v
npm run build
```

---

## Vercel Serverless Deployment & Database Caveat

`vercel.json` routes `/api/(.*)` to `api/index.py` and all SPA routes to `/index.html`.

> **CRITICAL SERVERLESS STORAGE CAVEAT:** In Vercel serverless environments, SQLite automatically uses `/tmp/security_warden.db` (and `/tmp/quarantine_store`, `/tmp/dest_delivery`). `/tmp` storage in serverless functions is **ephemeral** and resets across cold starts or instance recycling. It is suitable **only for demonstration deployments**. For production deployments, migrate the persistence layer to a managed external database (such as PostgreSQL) and external object storage for quarantine/delivery artifacts.
