import os

from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker


DATABASE_DIR = Path(__file__).resolve().parent

DATABASE_PATH = Path(
    os.getenv("LOGLENS_DATABASE_PATH")
    or str(DATABASE_DIR / "loglens.db")
).expanduser().resolve()

DATABASE_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"


engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False,
        "timeout": 30
    }
)


@event.listens_for(engine, "connect")
def configure_sqlite(dbapi_connection, connection_record):

    cursor = dbapi_connection.cursor()

    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=5000")

    cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


Base = declarative_base()


def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()