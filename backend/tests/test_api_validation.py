
from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_s3_bucket_name_too_short():
    response = client.post("/api/scan/s3/ab")

    assert response.status_code == 422


def test_s3_bucket_name_uppercase():
    response = client.post("/api/scan/s3/InvalidBucket")

    assert response.status_code == 422
