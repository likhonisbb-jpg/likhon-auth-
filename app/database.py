"""SQLAlchemy database engine and session management.

Supports both SQLite (local development) and PostgreSQL (Supabase, Neon, Render).
"""

from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from app.config import settings

is_sqlite = settings.DATABASE_URL.startswith("sqlite")

engine_kwargs: dict = {
    "pool_pre_ping": True,
}

if is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    # Tuned for free-tier PostgreSQL (Supabase / Neon) connection limits
    engine_kwargs["pool_size"] = 5
    engine_kwargs["max_overflow"] = 10
    engine_kwargs["pool_recycle"] = 300

engine = create_engine(settings.DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all database tables and apply safe column additions for existing DBs."""
    import app.models  # noqa: F401
    from sqlalchemy import inspect, text

    Base.metadata.create_all(bind=engine)

    # Safely add newly introduced columns on existing SQLite/PostgreSQL databases
    inspector = inspect(engine)
    if "applications" in inspector.get_table_names():
        existing_cols = {c["name"] for c in inspector.get_columns("applications")}
        migrations = [
            ("sheet_id", "VARCHAR(128)"),
            ("sheet_script_url", "VARCHAR(512)"),
            ("key_prefix", "VARCHAR(32) DEFAULT 'LIKHON-'"),
        ]
        with engine.begin() as conn:
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(
                        text(f"ALTER TABLE applications ADD COLUMN {col_name} {col_def}")
                    )

    # Auto-seed a ready-to-use default app & test key if database has no apps yet
    from app.models import Application, License, Subscription
    from app.security import generate_owner_id, generate_secret_key

    db = SessionLocal()
    try:
        if db.query(Application).count() == 0:
            default_app = Application(
                app_name="New Hidden 2027+",
                owner_id=generate_owner_id(),
                secret_key=generate_secret_key(),
                version="1.0",
                enabled=True,
                hwid_lock=True,
                sheet_id="LIKHON-DEFAULT-2027",
                key_prefix="LIKHON-",
            )
            db.add(default_app)
            db.flush()

            sub_default = Subscription(app_id=default_app.id, name="Default", level=1)
            sub_vip = Subscription(app_id=default_app.id, name="VIP", level=2)
            sub_life = Subscription(app_id=default_app.id, name="Lifetime", level=3)
            db.add_all([sub_default, sub_vip, sub_life])
            db.flush()

            starter_key = License(
                app_id=default_app.id,
                subscription_id=sub_life.id,
                key="LIKHON-DEMO-2027",
                duration_days=0,
                status="unused",
                note="Auto-generated starter Lifetime key",
            )
            db.add(starter_key)
            db.commit()
    finally:
        db.close()
