
from backend.app.db.database import SessionLocal
from backend.app.models.scan_result import ScanResult


# Save scan findings into database
def save_findings(findings, source="unknown"):

    db = SessionLocal()

    try:
        saved_records = []

        for finding in findings:

            record = ScanResult(
                resource=finding.get("resource", "Unknown"),
                service=finding.get("service", "Unknown"),
                issue=finding.get("issue", "Unknown"),
                severity=finding.get("severity", "Unknown"),
                status=finding.get("status"),
                risk_score=finding.get("risk_score"),
                risk_level=finding.get("risk_level"),
                source=source
            )

            db.add(record)
            saved_records.append(record)

        db.commit()

        for record in saved_records:
            db.refresh(record)

        return saved_records

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


# Retrieve all saved scan findings (internal use)
def get_all_findings():

    db = SessionLocal()

    try:
        findings = (
            db.query(ScanResult)
            .order_by(ScanResult.id.desc())
            .all()
        )

        return findings

    finally:
        db.close()


# Retrieve only local demo findings for public history
def get_local_findings(limit=100):

    db = SessionLocal()

    try:
        findings = (
            db.query(ScanResult)
            .filter(ScanResult.source == "local")
            .order_by(ScanResult.id.desc())
            .limit(limit)
            .all()
        )

        return findings

    finally:
        db.close()
