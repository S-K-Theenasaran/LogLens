from unittest.mock import patch
from sqlalchemy.exc import SQLAlchemyError
from fastapi import HTTPException
from app.ingestion_routes import verify_api_key

with patch(
    "app.ingestion_routes.SessionLocal",
    side_effect=SQLAlchemyError("Simulated database outage")
):
    try:
        verify_api_key("ll_ing_" + "A" * 43)
    except HTTPException as error:
        assert error.status_code == 503
        print("PASS | Database outage handled safely")
    else:
        raise AssertionError("Expected HTTP 503")

print("DATABASE FAILURE REGRESSION: PASSED")
