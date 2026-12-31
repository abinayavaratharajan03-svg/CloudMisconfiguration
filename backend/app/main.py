
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.core.config import (
    APP_NAME,
    APP_VERSION,
    ENABLE_LIVE_AWS_SCANS,
    FRONTEND_URL
)

from backend.app.api.scan import (
    router as scan_router,
    history_router
)
from backend.app.api.local_scan import router as local_scan_router
from backend.app.db.init_db import initialize_database


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="AWS Cloud Misconfiguration Detection System"
)


# Initialize database when the application starts.
@app.on_event("startup")
def startup_event():
    initialize_database()


# CORS Configuration
allowed_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173"
]

# Add deployed frontend URL when configured.
if FRONTEND_URL:
    allowed_origins.append(FRONTEND_URL)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# Register live AWS scan routes only when explicitly enabled.
if ENABLE_LIVE_AWS_SCANS:
    app.include_router(scan_router)

# Keep scan history available independently of live AWS scans.
app.include_router(history_router)

# Always register safe local Moto demo scan routes.
app.include_router(local_scan_router)


@app.get("/")
def root():
    return {
        "message": "Cloud Misconfiguration Detection System is running",
        "version": APP_VERSION
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }
