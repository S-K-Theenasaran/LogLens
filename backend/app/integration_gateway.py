from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI


ROOT_DIR = Path(__file__).resolve().parents[2]

load_dotenv(ROOT_DIR / ".env")


from app.ingestion_routes import router as ingestion_router


app = FastAPI(
    title="LogLens Integration API",
    version="2.0.0",
    description="Authenticated application log ingestion",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)


app.include_router(ingestion_router)