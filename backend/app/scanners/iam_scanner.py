
from datetime import datetime, timezone

from botocore.exceptions import ClientError


# 1. Scan IAM Users and Check MFA
def scan_iam_users(iam_client):
    findings = []

    try:
        paginator = iam_client.get_paginator("list_users")

        for page in paginator.paginate():
            users = page.get("Users", [])

            for user in users:
                username = user.get("UserName")

                mfa_response = iam_client.list_mfa_devices(
                    UserName=username
                )

                mfa_devices = mfa_response.get("MFADevices", [])

                if not mfa_devices:
                    findings.append({
                        "resource": username,
                        "service": "IAM",
                        "issue": "IAM user does not have MFA enabled",
                        "severity": "High"
                    })

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "UnknownError")

        findings.append({
            "resource": "IAM",
            "service": "IAM",
            "issue": f"Unable to scan IAM users: {error_code}",
            "severity": "Unknown"
        })

    except Exception as error:
        findings.append({
            "resource": "IAM",
            "service": "IAM",
            "issue": (
                "Unexpected error while scanning IAM users: "
                f"{type(error).__name__}"
            ),
            "severity": "Unknown"
        })

    return findings


# 2. Scan IAM Access Keys
def scan_iam_access_keys(iam_client):
    findings = []

    try:
        user_paginator = iam_client.get_paginator("list_users")

        current_time = datetime.now(timezone.utc)

        for user_page in user_paginator.paginate():
            users = user_page.get("Users", [])

            for user in users:
                username = user.get("UserName")

                key_paginator = iam_client.get_paginator(
                    "list_access_keys"
                )

                for key_page in key_paginator.paginate(
                    UserName=username
                ):
                    access_keys = key_page.get(
                        "AccessKeyMetadata", []
                    )

                    for key in access_keys:

                        key_id = key.get("AccessKeyId")
                        key_status = key.get("Status")
                        created_date = key.get("CreateDate")

                        # Only analyze active access keys
                        if key_status != "Active":
                            continue

                        # Calculate access key age
                        key_age_days = None

                        if created_date:
                            if created_date.tzinfo is None:
                                created_date = created_date.replace(
                                    tzinfo=timezone.utc
                                )

                            key_age_days = (
                                current_time - created_date
                            ).days

                        # Get last-used information
                        last_used_response = (
                            iam_client.get_access_key_last_used(
                                AccessKeyId=key_id
                            )
                        )

                        last_used_details = last_used_response.get(
                            "AccessKeyLastUsed", {}
                        )

                        last_used_date = last_used_details.get(
                            "LastUsedDate"
                        )

                        # Normalize timezone
                        if (
                            last_used_date
                            and last_used_date.tzinfo is None
                        ):
                            last_used_date = last_used_date.replace(
                                tzinfo=timezone.utc
                            )

                        last_used_days = None

                        if last_used_date:
                            last_used_days = (
                                current_time - last_used_date
                            ).days

                        # Check 1: Never used for more than 90 days
                        if (
                            last_used_date is None
                            and key_age_days is not None
                            and key_age_days > 90
                        ):
                            findings.append({
                                "resource": username,
                                "service": "IAM",
                                "issue": (
                                    "Active access key has never been used "
                                    "and is older than 90 days"
                                ),
                                "severity": "High"
                            })

                        # Check 2: Not used for more than 90 days
                        elif (
                            last_used_days is not None
                            and last_used_days > 90
                        ):
                            findings.append({
                                "resource": username,
                                "service": "IAM",
                                "issue": (
                                    "Active access key has not been used "
                                    "for more than 90 days"
                                ),
                                "severity": "Medium"
                            })

                        # Check 3: Key age is more than 90 days
                        elif (
                            key_age_days is not None
                            and key_age_days > 90
                        ):
                            findings.append({
                                "resource": username,
                                "service": "IAM",
                                "issue": (
                                    "Active access key is older than "
                                    "90 days"
                                ),
                                "severity": "Medium"
                            })

                        # Check 4: Active key observation
                        else:
                            findings.append({
                                "resource": username,
                                "service": "IAM",
                                "issue": "Active access key detected",
                                "severity": "Low"
                            })

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "UnknownError")

        findings.append({
            "resource": "IAM",
            "service": "IAM",
            "issue": f"Unable to scan access keys: {error_code}",
            "severity": "Unknown"
        })

    except Exception as error:
        findings.append({
            "resource": "IAM",
            "service": "IAM",
            "issue": (
                "Unexpected error while scanning IAM access keys: "
                f"{type(error).__name__}"
            ),
            "severity": "Unknown"
        })

    return findings
