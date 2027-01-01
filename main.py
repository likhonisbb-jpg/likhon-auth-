"""Likhon Auth — FastAPI entrypoint."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import init_db
from app.routers import admin, client

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database tables on startup."""
    init_db()
    yield


app = FastAPI(
    title=settings.APP_TITLE,
    version=settings.APP_VERSION,
    description="Self-hosted, 100% free KeyAuth-style authentication and licensing platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routers
app.include_router(client.router)
app.include_router(admin.router)

# Serve static assets
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/health", tags=["System"])
def health_check():
    """Health check endpoint for Render / Koyeb zero-downtime monitoring."""
    return JSONResponse({"status": "ok", "service": settings.APP_TITLE, "version": settings.APP_VERSION})


@app.get("/", include_in_schema=False)
def serve_landing_page():
    """Serve the monochrome glassmorphic Landing Page."""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return RedirectResponse(url="/admin")


@app.get("/admin", include_in_schema=False)
def serve_admin_dashboard():
    """Serve the monochrome glassmorphic Admin Dashboard."""
    admin_file = STATIC_DIR / "admin.html"
    if admin_file.exists():
        return FileResponse(str(admin_file))
    return JSONResponse(
        {
            "service": settings.APP_TITLE,
            "version": settings.APP_VERSION,
            "docs": "/docs",
            "health": "/health",
        }
    )


if __name__ == "__main__":
    import os
    import uvicorn

    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
