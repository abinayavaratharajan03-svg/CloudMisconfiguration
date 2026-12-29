
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.main import app
from backend.app.db.database import Base
from backend.app.services import database_service


client = TestClient(app)


# Temporary database fixture for every local API test
@pytest.fixture(autouse=True)
def temporary_test_database(tmp_path, monkeypatch):

    test_database_path = tmp_path / "test_local_api_database.db"

    test_database_url = f"sqlite:///{test_database_path}"

    test_engine = create_engine(
        test_database_url,
        connect_args={"check_same_thread": False}
    )

    Base.metadata.create_all(bind=test_engine)

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine
    )

    monkeypatch.setattr(
        database_service,
        "SessionLocal",
        TestSessionLocal
    )

    yield

    test_engine.dispose()


# 1. Test Local S3 Demo Scan
def test_local_s3_scan_api():

    response = client.post("/api/local-scan/s3")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "Local demo scan completed successfully"
    assert data["total_findings"] == 2

    findings = data["findings"]

    assert all(finding["source"] == "local" for finding in findings)

    issues = [
        finding["issue"]
        for finding in findings
    ]

    assert any("Public Access Block" in issue for issue in issues)
    assert any("versioning" in issue.lower() for issue in issues)


# 2. Test Local IAM Demo Scan
def test_local_iam_scan_api():

    response = client.post("/api/local-scan/iam")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "Local demo scan completed successfully"
    assert data["total_findings"] == 2

    findings = data["findings"]

    assert all(finding["source"] == "local" for finding in findings)

    issues = [
        finding["issue"]
        for finding in findings
    ]

    assert any("MFA" in issue for issue in issues)
    assert any("Active access key" in issue for issue in issues)


# 3. Test Local S3 findings are saved in database
def test_local_s3_findings_saved():

    response = client.post("/api/local-scan/s3")

    assert response.status_code == 200

    saved_findings = database_service.get_all_findings()

    assert len(saved_findings) == 2
    assert all(finding.source == "local" for finding in saved_findings)


# 4. Test Local IAM findings are saved in database
def test_local_iam_findings_saved():

    response = client.post("/api/local-scan/iam")

    assert response.status_code == 200

    saved_findings = database_service.get_all_findings()

    assert len(saved_findings) == 2
    assert all(finding.source == "local" for finding in saved_findings)
