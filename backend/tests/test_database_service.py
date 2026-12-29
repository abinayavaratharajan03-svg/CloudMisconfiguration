
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.db.database import Base
from backend.app.models.scan_result import ScanResult
from backend.app.services import database_service


def test_save_and_retrieve_findings(tmp_path, monkeypatch):

    # 1. Create a temporary SQLite database
    test_database_path = tmp_path / "test_database.db"

    test_database_url = f"sqlite:///{test_database_path}"

    test_engine = create_engine(
        test_database_url,
        connect_args={"check_same_thread": False}
    )

    # 2. Create tables in the temporary database
    Base.metadata.create_all(bind=test_engine)

    # 3. Create a separate session for testing
    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine
    )

    # 4. Replace production SessionLocal with test SessionLocal
    monkeypatch.setattr(
        database_service,
        "SessionLocal",
        TestSessionLocal
    )

    # 5. Prepare test findings
    test_findings = [
        {
            "resource": "database-test-bucket",
            "service": "S3",
            "issue": "Encryption missing",
            "severity": "High",
            "status": "High Risk",
            "risk_score": 75,
            "risk_level": "High"
        }
    ]

    # 6. Save findings
    saved_records = database_service.save_findings(
        test_findings
    )

    assert len(saved_records) == 1
    assert saved_records[0].resource == "database-test-bucket"

    # 7. Retrieve findings
    retrieved_records = database_service.get_all_findings()

    assert len(retrieved_records) == 1

    assert retrieved_records[0].resource == "database-test-bucket"

    assert retrieved_records[0].severity == "High"

    # 8. Close temporary database connection
    test_engine.dispose()
