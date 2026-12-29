# Cloud Misconfiguration Detection System
# Rules Engine


def evaluate_findings(findings):

    evaluated_findings = []

    for finding in findings:

        issue = finding.get("issue", "")
        severity = finding.get("severity", "Unknown")

        # Create evaluated finding
        evaluated_finding = {
            "resource": finding.get("resource"),
            "service": finding.get("service"),
            "issue": issue,
            "severity": severity,
            "status": "Needs Review"
        }

        # Evaluate security findings
        if severity == "Critical":
            evaluated_finding["status"] = "Critical Risk"

        elif severity == "High":
            evaluated_finding["status"] = "High Risk"

        elif severity == "Medium":
            evaluated_finding["status"] = "Medium Risk"

        elif severity == "Low":
            evaluated_finding["status"] = "Low Risk"

        else:
            evaluated_finding["status"] = "Manual Review Required"

        evaluated_findings.append(evaluated_finding)

    return evaluated_findings