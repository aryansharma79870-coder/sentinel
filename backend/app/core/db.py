from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from pymongo import MongoClient
import redis

from app.core.config import settings

# --- PostgreSQL: structured data (users, cases, alerts) ---
# SQLite is supported as a test backend (POSTGRES_URL=sqlite:///./test.db).
# It needs check_same_thread=False because FastAPI runs sync endpoints in a
# worker thread while the connection pool is shared.
_engine_kwargs = {"pool_pre_ping": True}
if settings.POSTGRES_URL.startswith("sqlite"):
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(settings.POSTGRES_URL, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# --- MongoDB: unstructured threat-intel feeds ---
mongo_client = MongoClient(settings.MONGO_URL)
mongo_db = mongo_client[settings.MONGO_DB_NAME]

# --- Redis: pub/sub for live alerts + caching ---
# A short connect timeout matters: with Redis down, "localhost" makes Windows
# try IPv6 then IPv4 and each attempt can take ~2 s, which stalled every scan.
redis_client = redis.from_url(
    settings.REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=0.5,
    socket_timeout=5,
)
