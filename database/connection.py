import os

from sqlalchemy import (
    create_engine, BigInteger, DateTime,
    cast, extract, func, literal_column
)
from sqlalchemy.engine import make_url
from sqlalchemy.orm import declarative_base, sessionmaker


DATABASE_URL = os.environ["DATABASE_URL"]

if make_url(DATABASE_URL).drivername != "postgresql+psycopg":
    raise RuntimeError("PostgreSQL is required")

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    hide_parameters=True,
    connect_args={"connect_timeout": 10}
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def epoch_seconds(column):

    return cast(
        func.floor(
            extract(
                "epoch",
                cast(column, DateTime(timezone=True))
            )
        ),
        BigInteger
    )


def epoch_bucket(epoch, step):

    interval = literal_column(str(int(step)))

    return epoch - epoch % interval


def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()
