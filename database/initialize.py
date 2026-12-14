from sqlalchemy import inspect

from database.connection import Base, engine, DATABASE_PATH
from database import models


def initialize_database():

    Base.metadata.create_all(bind=engine)

    inspector = inspect(engine)

    tables = inspector.get_table_names()

    print("LogLens database initialized successfully!")
    print(f"Database location: {DATABASE_PATH}")

    print("\nAvailable tables:")

    for table in tables:
        print(f" - {table}")


if __name__ == "__main__":
    initialize_database()