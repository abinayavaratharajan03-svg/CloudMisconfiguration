
import logging

import boto3
from fastapi import APIRouter, HTTPException, Depends
from moto import mock_aws

from backend.app.core.config import AWS_REGION

from backend.app.scanners.s3_scanner import scan_s3_bucket
from backend.app.scanners.iam_scanner import (
    scan_iam_users,
    scan_iam_access_keys
)

from backend.app.rules.rules_engine import evaluate_findings
from backend.app.services.risk_assessment import assess_risk
from backend.app.services.database_service import save_findings
from backend.app.services.rate_limiter import check_demo_rate_limit

from backend.app.schemas.scan import ScanResponse


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/local-scan",
    tags=["Local Demo Scanning"]
)


def process_local_findings(findings):

    evaluated_findings = evaluate_findings(findings)

    assessed_findings = assess_risk(evaluated_findings)

    saved_records = save_findings(
        assessed_findings,
        source="local"
    )

    return {
        "message": "Local demo scan completed successfully",
        "total_findings": len(saved_records),
        "findings": saved_records
    }


# Local S3 Demo Scan
@router.post(
    "/s3",
    response_model=ScanResponse,
    dependencies=[Depends(check_demo_rate_limit)]
)
def local_s3_scan():

    try:
        logger.info("Starting local Moto S3 demo scan.")

        # All AWS operations stay inside Moto's mock environment.
        with mock_aws():

            s3_client = boto3.client(
                "s3",
                region_name=AWS_REGION
            )

            bucket_name = "cloudguard-local-demo-bucket"

            # Create a demo bucket without additional security controls.
            if AWS_REGION == "us-east-1":
                s3_client.create_bucket(
                    Bucket=bucket_name
                )
            else:
                s3_client.create_bucket(
                    Bucket=bucket_name,
                    CreateBucketConfiguration={
                        "LocationConstraint": AWS_REGION
                    }
                )

            # Reuse the existing S3 scanner.
            findings = scan_s3_bucket(
                bucket_name,
                s3_client
            )

            result = process_local_findings(findings)

        logger.info(
            "Local S3 demo completed. Findings: %d",
            result["total_findings"]
        )

        return result

    except Exception:
        logger.exception("Local S3 demo scan failed.")

        raise HTTPException(
            status_code=500,
            detail="Local S3 demo scan failed. Check backend logs."
        )


# Local IAM Demo Scan
@router.post(
    "/iam",
    response_model=ScanResponse,
    dependencies=[Depends(check_demo_rate_limit)]
)
def local_iam_scan():

    try:
        logger.info("Starting local Moto IAM demo scan.")

        # All AWS operations stay inside Moto's mock environment.
        with mock_aws():

            iam_client = boto3.client(
                "iam",
                region_name=AWS_REGION
            )

            username = "cloudguard-demo-user"

            # Create a demo IAM user without MFA.
            iam_client.create_user(
                UserName=username
            )

            # Create an active demo access key.
            # Secret credentials are never returned or logged.
            iam_client.create_access_key(
                UserName=username
            )

            # Reuse the existing IAM scanners.
            user_findings = scan_iam_users(
                iam_client
            )

            key_findings = scan_iam_access_keys(
                iam_client
            )

            findings = user_findings + key_findings

            result = process_local_findings(findings)

        logger.info(
            "Local IAM demo completed. Findings: %d",
            result["total_findings"]
        )

        return result

    except Exception:
        logger.exception("Local IAM demo scan failed.")

        raise HTTPException(
            status_code=500,
            detail="Local IAM demo scan failed. Check backend logs."
        )
