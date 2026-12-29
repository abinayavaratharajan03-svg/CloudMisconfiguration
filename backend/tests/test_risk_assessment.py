
from backend.app.services.risk_assessment import (
    calculate_risk_score,
    determine_risk_level,
    assess_risk
)


# 1. Test high severity base score
def test_high_risk_score():
    finding = {
        "severity": "High"
    }

    score = calculate_risk_score(finding)

    assert score == 75


# 2. Test critical risk level
def test_critical_risk_level():
    assert determine_risk_level(90) == "Critical"


# 3. Test medium risk level
def test_medium_risk_level():
    assert determine_risk_level(50) == "Medium"


# 4. Test low risk level
def test_low_risk_level():
    assert determine_risk_level(25) == "Low"


# 5. Test assess risk
def test_assess_risk():
    findings = [
        {
            "resource": "test-bucket",
            "service": "S3",
            "issue": "Encryption missing",
            "severity": "High"
        }
    ]

    results = assess_risk(findings)

    assert len(results) == 1
    assert results[0]["risk_score"] == 75
    assert results[0]["risk_level"] == "High"


# 6. Test context-based risk scoring
def test_context_based_risk_score():
    finding = {
        "severity": "High",
        "exposure": "Public",
        "impact": "Severe",
        "data_sensitivity": "High",
        "likelihood": "High"
    }

    score = calculate_risk_score(finding)

    assert score == 100


# 7. Test private resource context
def test_private_resource_risk_score():
    finding = {
        "severity": "Medium",
        "exposure": "Private",
        "impact": "Minor",
        "data_sensitivity": "Low",
        "likelihood": "Low"
    }

    score = calculate_risk_score(finding)

    assert score == 55


# 8. Test unknown severity
def test_unknown_severity_score():
    finding = {
        "severity": "Unknown",
        "exposure": "Public"
    }

    score = calculate_risk_score(finding)

    assert score == 0


# 9. Test maximum risk score cap
def test_maximum_risk_score():
    finding = {
        "severity": "Critical",
        "exposure": "Public",
        "impact": "Severe",
        "data_sensitivity": "High",
        "likelihood": "High"
    }

    score = calculate_risk_score(finding)

    assert score == 100


# 10. Test unknown context values are ignored
def test_unknown_context_values():
    finding = {
        "severity": "High",
        "exposure": "Unknown",
        "impact": "Unknown",
        "data_sensitivity": "Unknown",
        "likelihood": "Unknown"
    }

    score = calculate_risk_score(finding)

    assert score == 75
