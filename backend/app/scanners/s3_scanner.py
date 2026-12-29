
from botocore.exceptions import ClientError


def create_error_finding(bucket_name, check_name, error_code):
    return {
        "resource": bucket_name,
        "service": "S3",
        "issue": f"Unable to check {check_name}: {error_code}",
        "severity": "Unknown"
    }


def scan_s3_bucket(bucket_name, s3_client):
    findings = []

    # 1. Check Public Access Block
    try:
        response = s3_client.get_public_access_block(
            Bucket=bucket_name
        )

        config = response.get(
            "PublicAccessBlockConfiguration", {}
        )

        required_settings = [
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets"
        ]

        if not all(
            config.get(setting, False)
            for setting in required_settings
        ):
            findings.append({
                "resource": bucket_name,
                "service": "S3",
                "issue": (
                    "S3 Public Access Block is not fully enabled. "
                    "This indicates a potential exposure-control gap; "
                    "it does not confirm that the bucket is public."
                ),
                "severity": "High"
            })

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "UnknownError")

        if error_code == "NoSuchPublicAccessBlockConfiguration":
            findings.append({
                "resource": bucket_name,
                "service": "S3",
                "issue": (
                    "S3 Public Access Block configuration is missing. "
                    "Potential exposure-control gap; public access "
                    "is not confirmed."
                ),
                "severity": "High"
            })
        else:
            findings.append(
                create_error_finding(
                    bucket_name,
                    "public access block",
                    error_code
                )
            )

    except Exception as error:
        findings.append(
            create_error_finding(
                bucket_name,
                "public access block",
                type(error).__name__
            )
        )

    # 2. Check Server-Side Encryption
    try:
        s3_client.get_bucket_encryption(
            Bucket=bucket_name
        )

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "UnknownError")

        if error_code == "ServerSideEncryptionConfigurationNotFoundError":
            # S3 applies default SSE-S3 encryption to new objects.
            # Missing explicit bucket-level configuration alone
            # is not treated as a security misconfiguration.
            pass
        else:
            findings.append(
                create_error_finding(
                    bucket_name,
                    "server-side encryption",
                    error_code
                )
            )

    except Exception as error:
        findings.append(
            create_error_finding(
                bucket_name,
                "server-side encryption",
                type(error).__name__
            )
        )

    # 3. Check Bucket Versioning
    try:
        response = s3_client.get_bucket_versioning(
            Bucket=bucket_name
        )

        if response.get("Status") != "Enabled":
            findings.append({
                "resource": bucket_name,
                "service": "S3",
                "issue": "S3 bucket versioning is not enabled",
                "severity": "Medium"
            })

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "UnknownError")

        findings.append(
            create_error_finding(
                bucket_name,
                "bucket versioning",
                error_code
            )
        )

    except Exception as error:
        findings.append(
            create_error_finding(
                bucket_name,
                "bucket versioning",
                type(error).__name__
            )
        )

    return findings
