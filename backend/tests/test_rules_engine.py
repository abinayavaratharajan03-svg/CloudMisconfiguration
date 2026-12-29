from backend.app.rules.rules_engine import evaluate_findings


def test_high_risk_finding():

    findings = [
        {
            "resource": "test-user",
            "service": "IAM",
            "issue": "IAM user does not have MFA enabled",
            "severity": "High"
        }
    ]

    results = evaluate_findings(findings)

    assert len(results) == 1
    assert results[0]["severity"] == "High"
    assert results[0]["status"] == "High Risk"


def test_medium_risk_finding():

    findings = [
        {
            "resource": "test-bucket",
            "service": "S3",
            "issue": "S3 bucket versioning is not enabled",
            "severity": "Medium"
        }
    ]

    results = evaluate_findings(findings)

    assert results[0]["status"] == "Medium Risk"


def test_unknown_severity():

    findings = [
        {
            "resource": "test-resource",
            "service": "AWS",
            "issue": "Unable to scan resource",
            "severity": "Unknown"
        }
    ]

    results = evaluate_findings(findings)

    assert results[0]["status"] == "Manual Review Required"