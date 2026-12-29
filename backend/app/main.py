
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.core.config import APP_NAME, APP_VERSION
from backend.app.api.scan import router as scan_router
from backend.app.api.local_scan import router as local_scan_router


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="AWS Cloud Misconfiguration Detection System"
)


# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Register existing AWS scan routes
app.include_router(scan_router)

# Register local Moto demo scan routes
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
