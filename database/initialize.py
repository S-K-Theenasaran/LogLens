from pathlib import Path

from alembic import command
from alembic.config import Config


def initialize_database():

    root = Path(__file__).resolve().parents[1]

    config = Config(str(root / "alembic.ini"))

    command.upgrade(config, "head")

    print("LogLens migrations completed successfully")


if __name__ == "__main__":
    initialize_database()
