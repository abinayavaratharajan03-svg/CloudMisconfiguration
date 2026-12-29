
# Cloud Misconfiguration Detection System
# Context-Based Risk Assessment Engine


def calculate_risk_score(finding):

    severity = finding.get("severity", "Unknown")

    # Base score from finding severity
    severity_scores = {
        "Critical": 90,
        "High": 75,
        "Medium": 50,
        "Low": 25,
        "Unknown": 0
    }

    base_score = severity_scores.get(severity, 0)

    # Unknown findings cannot receive an estimated risk score
    if severity not in severity_scores or severity == "Unknown":
        return 0

    # Context factors
    exposure = finding.get("exposure")
    impact = finding.get("impact")
    data_sensitivity = finding.get("data_sensitivity")
    likelihood = finding.get("likelihood")

    # Context values and their weights
    context_weights = {
        "exposure": {
            "Public": 20,
            "Private": 0
        },
        "impact": {
            "Severe": 15,
            "Moderate": 10,
            "Minor": 5
        },
        "data_sensitivity": {
            "High": 10,
            "Medium": 5,
            "Low": 0
        },
        "likelihood": {
            "High": 10,
            "Medium": 5,
            "Low": 0
        }
    }

    # Calculate only from supplied, recognized context
    context_score = 0

    for factor, values in context_weights.items():

        factor_value = finding.get(factor)

        if factor_value in values:
            context_score += values[factor_value]

    # Maximum score is 100
    risk_score = min(
        base_score + context_score,
        100
    )

    return risk_score


def determine_risk_level(risk_score):

    if risk_score >= 85:
        return "Critical"

    elif risk_score >= 70:
        return "High"

    elif risk_score >= 40:
        return "Medium"

    elif risk_score > 0:
        return "Low"

    else:
        return "Unknown"


def assess_risk(findings):

    assessed_findings = []

    for finding in findings:

        risk_score = calculate_risk_score(finding)

        risk_level = determine_risk_level(risk_score)

        assessed_finding = {
            **finding,
            "risk_score": risk_score,
            "risk_level": risk_level
        }

        assessed_findings.append(assessed_finding)

    return assessed_findings
