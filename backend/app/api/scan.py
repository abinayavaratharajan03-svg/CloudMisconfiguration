
import boto3
import ipaddress
import logging

from fastapi import APIRouter, HTTPException, Path
from botocore.exceptions import NoCredentialsError, BotoCoreError

from backend.app.core.config import AWS_REGION

from backend.app.scanners.s3_scanner import scan_s3_bucket
from backend.app.scanners.iam_scanner import (
    scan_iam_users,
    scan_iam_access_keys
)

from backend.app.rules.rules_engine import evaluate_findings
from backend.app.services.risk_assessment import assess_risk

from backend.app.services.database_service import (
    save_findings,
    get_local_findings
)

from backend.app.schemas.scan import ScanResponse


logger = logging.getLogger(__name__)


router = APIRouter(
    prefix="/api/scan",
    tags=["Cloud Security Scanning"]
)

history_router = APIRouter(
    prefix="/api/scan",
    tags=["Scan History"]
)


# S3 Bucket Name Validation
def validate_s3_bucket_name(bucket_name: str):

    if ".." in bucket_name:
        raise HTTPException(
            status_code=422,
            detail="S3 bucket name cannot contain consecutive periods."
        )

    if ".-" in bucket_name or "-." in bucket_name:
        raise HTTPException(
            status_code=422,
            detail="S3 bucket name cannot contain period-hyphen combinations."
        )

    if bucket_name.startswith(("xn--", "sthree-", "amzn_s3_demo_")):
        raise HTTPException(
            status_code=422,
            detail="S3 bucket name uses a reserved prefix."
        )

    try:
        ipaddress.ip_address(bucket_name)
        raise HTTPException(
            status_code=422,
            detail="S3 bucket name cannot be formatted as an IP address."
        )
    except ValueError:
        pass


# S3 Bucket Scan Endpoint
@router.post("/s3/{bucket_name}", response_model=ScanResponse)
def scan_s3(
    bucket_name: str = Path(
        ...,
        min_length=3,
        max_length=63,
        pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$",
        description="Valid S3 bucket name"
    )
):

    validate_s3_bucket_name(bucket_name)

    try:
        logger.info("Starting S3 scan for bucket: %s", bucket_name)

        s3_client = boto3.client("s3", region_name=AWS_REGION)

        findings = scan_s3_bucket(bucket_name, s3_client)

        evaluated_findings = evaluate_findings(findings)
        assessed_findings = assess_risk(evaluated_findings)
        saved_records = save_findings(assessed_findings)

        logger.info(
            "S3 scan completed for bucket: %s. Findings: %d",
            bucket_name,
            len(saved_records)
        )

        return {
            "message": "S3 scan completed successfully",
            "total_findings": len(saved_records),
            "findings": saved_records
        }

    except NoCredentialsError:
        logger.warning("AWS credentials are not configured for S3 scanning.")
        raise HTTPException(
            status_code=503,
            detail="AWS credentials are not configured."
        )

    except BotoCoreError:
        logger.exception("AWS communication error during S3 scan.")
        raise HTTPException(
            status_code=502,
            detail="AWS service communication failed."
        )

    except Exception:
        logger.exception("Unexpected error during S3 scan.")
        raise HTTPException(
            status_code=500,
            detail="S3 scan failed. Check backend logs."
        )


# IAM Scan Endpoint
@router.post("/iam", response_model=ScanResponse)
def scan_iam():

    try:
        logger.info("Starting IAM scan.")

        iam_client = boto3.client("iam", region_name=AWS_REGION)

        user_findings = scan_iam_users(iam_client)
        key_findings = scan_iam_access_keys(iam_client)

        findings = user_findings + key_findings

        evaluated_findings = evaluate_findings(findings)
        assessed_findings = assess_risk(evaluated_findings)
        saved_records = save_findings(assessed_findings)

        logger.info(
            "IAM scan completed. Findings: %d",
            len(saved_records)
        )

        return {
            "message": "IAM scan completed successfully",
            "total_findings": len(saved_records),
            "findings": saved_records
        }

    except NoCredentialsError:
        logger.warning("AWS credentials are not configured for IAM scanning.")
        raise HTTPException(
            status_code=503,
            detail="AWS credentials are not configured."
        )

    except BotoCoreError:
        logger.exception("AWS communication error during IAM scan.")
        raise HTTPException(
            status_code=502,
            detail="AWS service communication failed."
        )

    except Exception:
        logger.exception("Unexpected error during IAM scan.")
        raise HTTPException(
            status_code=500,
            detail="IAM scan failed. Check backend logs."
        )


# Scan History Endpoint
@history_router.get("/history", response_model=ScanResponse)
def get_scan_history():

    try:
        logger.info("Retrieving local demo scan history.")

        records = get_local_findings()

        logger.info(
            "Local scan history retrieved. Records: %d",
            len(records)
        )

        return {
            "message": "Scan history retrieved successfully",
            "total_findings": len(records),
            "findings": records
        }

    except Exception:
        logger.exception("Failed to retrieve scan history.")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve scan history."
        )
