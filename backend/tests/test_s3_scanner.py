
import boto3

from unittest.mock import patch
from botocore.exceptions import ClientError
from moto import mock_aws

from backend.app.scanners.s3_scanner import scan_s3_bucket


def create_test_bucket(s3_client, bucket_name):
    s3_client.create_bucket(
        Bucket=bucket_name,
        CreateBucketConfiguration={
            "LocationConstraint": "ap-south-1"
        }
    )

    # Enable all public access protections
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    # Enable encryption
    s3_client.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }
            ]
        }
    )

    # Enable versioning
    s3_client.put_bucket_versioning(
        Bucket=bucket_name,
        VersioningConfiguration={
            "Status": "Enabled"
        }
    )


def create_client_error(error_code, operation_name):
    return ClientError(
        {
            "Error": {
                "Code": error_code,
                "Message": error_code
            }
        },
        operation_name
    )


# 1. Test fully secured S3 bucket
@mock_aws
def test_s3_bucket_public_access_block():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-test-bucket"
    create_test_bucket(s3_client, bucket_name)

    findings = scan_s3_bucket(bucket_name, s3_client)

    assert findings == []


# 2. Test incomplete Public Access Block
@mock_aws
def test_s3_bucket_incomplete_public_access_block():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-risk-test"
    create_test_bucket(s3_client, bucket_name)

    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    findings = scan_s3_bucket(bucket_name, s3_client)

    assert len(findings) == 1
    assert findings[0]["severity"] == "High"
    assert findings[0]["service"] == "S3"
    assert "does not confirm" in findings[0]["issue"]


# 3. Test missing explicit encryption configuration
@mock_aws
def test_s3_bucket_missing_encryption():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-encryption-test"
    create_test_bucket(s3_client, bucket_name)

    s3_client.delete_bucket_encryption(
        Bucket=bucket_name
    )

    findings = scan_s3_bucket(bucket_name, s3_client)

    encryption_findings = [
        finding for finding in findings
        if "encryption" in finding["issue"].lower()
    ]

    assert len(encryption_findings) == 0


# 4. Test bucket versioning disabled
@mock_aws
def test_s3_bucket_missing_versioning():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-versioning-test"
    create_test_bucket(s3_client, bucket_name)

    s3_client.put_bucket_versioning(
        Bucket=bucket_name,
        VersioningConfiguration={
            "Status": "Suspended"
        }
    )

    findings = scan_s3_bucket(bucket_name, s3_client)

    versioning_findings = [
        finding for finding in findings
        if "versioning" in finding["issue"].lower()
    ]

    assert len(versioning_findings) == 1
    assert versioning_findings[0]["severity"] == "Medium"


# 5. Test Public Access Block AccessDenied
@mock_aws
def test_s3_public_access_block_access_denied():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-access-denied"
    create_test_bucket(s3_client, bucket_name)

    with patch.object(
        s3_client,
        "get_public_access_block",
        side_effect=create_client_error(
            "AccessDenied",
            "GetPublicAccessBlock"
        )
    ):
        findings = scan_s3_bucket(bucket_name, s3_client)

    assert len(findings) == 1
    assert findings[0]["severity"] == "Unknown"
    assert "AccessDenied" in findings[0]["issue"]


# 6. Test missing Public Access Block configuration
@mock_aws
def test_s3_missing_public_access_block_configuration():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-no-public-block"
    create_test_bucket(s3_client, bucket_name)

    with patch.object(
        s3_client,
        "get_public_access_block",
        side_effect=create_client_error(
            "NoSuchPublicAccessBlockConfiguration",
            "GetPublicAccessBlock"
        )
    ):
        findings = scan_s3_bucket(bucket_name, s3_client)

    public_findings = [
        finding for finding in findings
        if "Public Access Block" in finding["issue"]
    ]

    assert len(public_findings) == 1
    assert public_findings[0]["severity"] == "High"
    assert "not confirmed" in public_findings[0]["issue"]


# 7. Test unexpected exception during versioning check
@mock_aws
def test_s3_versioning_unexpected_exception():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-unexpected-error"
    create_test_bucket(s3_client, bucket_name)

    with patch.object(
        s3_client,
        "get_bucket_versioning",
        side_effect=RuntimeError("Unexpected test error")
    ):
        findings = scan_s3_bucket(bucket_name, s3_client)

    versioning_findings = [
        finding for finding in findings
        if "versioning" in finding["issue"].lower()
    ]

    assert len(versioning_findings) == 1
    assert versioning_findings[0]["severity"] == "Unknown"
    assert "RuntimeError" in versioning_findings[0]["issue"]


# 8. Test encryption AccessDenied
@mock_aws
def test_s3_encryption_access_denied():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-encryption-denied"
    create_test_bucket(s3_client, bucket_name)

    with patch.object(
        s3_client,
        "get_bucket_encryption",
        side_effect=create_client_error(
            "AccessDenied",
            "GetBucketEncryption"
        )
    ):
        findings = scan_s3_bucket(bucket_name, s3_client)

    encryption_findings = [
        finding for finding in findings
        if "server-side encryption" in finding["issue"].lower()
    ]

    assert len(encryption_findings) == 1
    assert encryption_findings[0]["severity"] == "Unknown"
    assert "AccessDenied" in encryption_findings[0]["issue"]


# 9. Test versioning AccessDenied
@mock_aws
def test_s3_versioning_access_denied():
    s3_client = boto3.client(
        "s3",
        region_name="ap-south-1"
    )

    bucket_name = "cloud-scanner-version-denied"
    create_test_bucket(s3_client, bucket_name)

    with patch.object(
        s3_client,
        "get_bucket_versioning",
        side_effect=create_client_error(
            "AccessDenied",
            "GetBucketVersioning"
        )
    ):
        findings = scan_s3_bucket(bucket_name, s3_client)

    versioning_findings = [
        finding for finding in findings
        if "versioning" in finding["issue"].lower()
    ]

    assert len(versioning_findings) == 1
    assert versioning_findings[0]["severity"] == "Unknown"
    assert "AccessDenied" in versioning_findings[0]["issue"]
