
import boto3
import pytest

from moto import mock_aws
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.main import app
from backend.app.db.database import Base
from backend.app.services import database_service


client = TestClient(app)


# Temporary database fixture for every API test
@pytest.fixture(autouse=True)
def temporary_test_database(tmp_path, monkeypatch):

    test_database_path = tmp_path / "test_api_database.db"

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


# 1. Test S3 Scan API
@mock_aws
def test_s3_scan_api():

    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    s3_client.create_bucket(
        Bucket="api-test-bucket",
        CreateBucketConfiguration={
            "LocationConstraint": "ap-south-1"
        }
    )

    s3_client.put_public_access_block(
        Bucket="api-test-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    s3_client.put_bucket_encryption(
        Bucket="api-test-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "AES256"
                }
            }]
        }
    )

    s3_client.put_bucket_versioning(
        Bucket="api-test-bucket",
        VersioningConfiguration={
            "Status": "Enabled"
        }
    )

    response = client.post(
        "/api/scan/s3/api-test-bucket"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "S3 scan completed successfully"
    assert data["total_findings"] == 0
    assert data["findings"] == []


# 2. Test IAM Scan API
@mock_aws
def test_iam_scan_api():

    iam_client = boto3.client(
        "iam",
        region_name="ap-south-1"
    )

    iam_client.create_user(
        UserName="api-test-user"
    )

    iam_client.create_access_key(
        UserName="api-test-user"
    )

    response = client.post("/api/scan/iam")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "IAM scan completed successfully"
    assert data["total_findings"] == 2

    issues = [
        finding["issue"]
        for finding in data["findings"]
    ]

    assert any("MFA" in issue for issue in issues)
    assert any("Active access key" in issue for issue in issues)


# 3. Test empty scan history
def test_empty_scan_history():

    response = client.get("/api/scan/history")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "Scan history retrieved successfully"
    assert data["total_findings"] == 0
    assert data["findings"] == []


# 4. Test scan history with saved findings
def test_scan_history_with_records():

    test_findings = [
        {
            "resource": "history-test-bucket",
            "service": "S3",
            "issue": "Server-side encryption is missing",
            "severity": "High",
            "status": "High Risk",
            "risk_score": 75,
            "risk_level": "High"
        }
    ]

    database_service.save_findings(test_findings,source="local")

    response = client.get("/api/scan/history")

    assert response.status_code == 200

    data = response.json()

    assert data["message"] == "Scan history retrieved successfully"
    assert data["total_findings"] == 1

    finding = data["findings"][0]

    assert finding["resource"] == "history-test-bucket"
    assert finding["service"] == "S3"
    assert finding["severity"] == "High"
    assert finding["risk_score"] == 75
# 5. Test public history hides non-local findings
def test_scan_history_excludes_non_local_records():

    local_findings = [
        {
            "resource": "local-demo-bucket",
            "service": "S3",
            "issue": "Demo local finding",
            "severity": "High",
            "status": "High Risk",
            "risk_score": 75,
            "risk_level": "High"
        }
    ]

    private_findings = [
        {
            "resource": "private-aws-bucket",
            "service": "S3",
            "issue": "Private AWS finding",
            "severity": "Critical",
            "status": "Critical Risk",
            "risk_score": 90,
            "risk_level": "Critical"
        },
        {
            "resource": "unknown-resource",
            "service": "IAM",
            "issue": "Unknown source finding",
            "severity": "Medium",
            "status": "Medium Risk",
            "risk_score": 50,
            "risk_level": "Medium"
        }
    ]

    database_service.save_findings(
        local_findings,
        source="local"
    )

    database_service.save_findings(
        private_findings,
        source="aws"
    )

    database_service.save_findings(
        private_findings
    )

    response = client.get("/api/scan/history")

    assert response.status_code == 200

    data = response.json()

    assert data["total_findings"] == 1
    assert data["findings"][0]["resource"] == "local-demo-bucket"

    returned_resources = [
        finding["resource"]
        for finding in data["findings"]
    ]

    assert "private-aws-bucket" not in returned_resources
    assert "unknown-resource" not in returned_resources