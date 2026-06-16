from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base
from sqlalchemy.orm import sessionmaker

# ---------------------------------------------------------------------------
# Database URL
# ---------------------------------------------------------------------------
# "sqlite:///./securelog.db" tells SQLAlchemy to create (or open) a file
# called securelog.db in the same directory as the running process.
# The three slashes mean "relative path"; four slashes would be absolute.
DATABASE_URL = "sqlite:///./securelog.db"

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
# The engine is the low-level connection to the database.
# connect_args={"check_same_thread": False} is required for SQLite when used
# with FastAPI because FastAPI may handle a single request across multiple
# threads, and SQLite's default safety check would raise an error without it.
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

# ---------------------------------------------------------------------------
# Session factory
# ---------------------------------------------------------------------------
# SessionLocal is a factory that produces individual database sessions.
# autocommit=False  → we control when changes are committed (safer)
# autoflush=False   → SQLAlchemy won't auto-send pending changes before a query
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
)

# ---------------------------------------------------------------------------
# Declarative base
# ---------------------------------------------------------------------------
# Base is the parent class that all SQLAlchemy model classes will inherit.
# It keeps a registry of every table we define so SQLAlchemy knows how to
# create them when we call Base.metadata.create_all(engine).
Base = declarative_base()

# ---------------------------------------------------------------------------
# Dependency — used by FastAPI route functions
# ---------------------------------------------------------------------------
# get_db() is a generator that:
#   1. Opens a fresh database session before a request is handled
#   2. Yields it to the route function (via FastAPI's Depends system)
#   3. Always closes it when the request is finished — even if an error occurred
# This pattern ensures we never leak open database connections.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
