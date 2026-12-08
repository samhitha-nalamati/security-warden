"""FastAPI application entry point for local uvicorn and Vercel serverless deployment."""

from contextlib import asynccontextmanager
import logging
import os
import sys

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Ensure repository root is importable when deployed as api/index.py
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

load_dotenv()

from backend.database import get_turso_config, init_db, is_serverless_env  # noqa: E402
from backend.routes.admin_routes import router as admin_router  # noqa: E402
from backend.routes.analyst_routes import router as analyst_router  # noqa: E402
from backend.routes.auth_routes import router as auth_router  # noqa: E402
from backend.routes.chat_routes import router as chat_router  # noqa: E402
from backend.routes.contact_routes import router as contact_router  # noqa: E402
from backend.routes.firewall_routes import router as firewall_router  # noqa: E402
from backend.routes.proxy_routes import router as proxy_router  # noqa: E402
from backend.routes.threat_routes import router as threat_router  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("security_warden")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    logger.info("Security Warden initialized (serverless=%s)", is_serverless_env())
    yield


# Ensure DB initializes on serverless cold start even if lifespan is skipped by adapter
init_db()

app = FastAPI(
    title="Security Warden API",
    description="Autonomous Agentic AI-Powered In-Line Proxy File Monitoring & Threat Mitigation Platform",
    version="1.0.0",
    lifespan=lifespan,
)

raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
allowed_origins = [origin.strip() for origin in raw_origins.split(",") if origin.strip() and origin.strip() != "*"]
for vercel_host_var in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
    vercel_host = os.getenv(vercel_host_var, "").strip()
    if vercel_host:
        origin = vercel_host if vercel_host.startswith("http") else f"https://{vercel_host}"
        if origin not in allowed_origins:
            allowed_origins.append(origin)
if not allowed_origins:
    allowed_origins = ["http://localhost:5173", "http://127.0.0.1:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "X-Auth-Token", "X-Forwarded-Authorization", "Content-Type", "X-Idempotency-Key"],
)


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": True, "detail": exc.detail},
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    first_err = exc.errors()[0] if exc.errors() else {}
    msg = first_err.get("msg", "Invalid request parameters.")
    return JSONResponse(
        status_code=422,
        content={"error": True, "detail": f"Validation error: {msg}"},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled backend error: %s", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"error": True, "detail": "An internal security gateway error occurred."},
    )


@app.get("/api/health", tags=["Health"])
def health_check() -> dict[str, str | bool]:
    """Minimal operational health probe."""
    return {
        "status": "healthy",
        "service": "Security Warden Gateway",
        "db_backend": "turso" if get_turso_config() else "sqlite",
        "serverless_ephemeral_db": is_serverless_env(),
    }


app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(analyst_router)
app.include_router(proxy_router)
app.include_router(threat_router)
app.include_router(firewall_router)
app.include_router(chat_router)
app.include_router(contact_router)
