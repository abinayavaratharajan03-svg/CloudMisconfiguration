
import boto3

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from moto import mock_aws

from backend.app.scanners.iam_scanner import (
    scan_iam_users,
    scan_iam_access_keys
)


# Helper: Simulate multiple AWS response pages
class FakePaginator:

    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return iter(self.pages)


# 1. Test IAM user without MFA
@mock_aws
def test_iam_user_without_mfa():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="test-user")

    findings = scan_iam_users(iam_client)

    assert len(findings) == 1
    assert findings[0]["service"] == "IAM"
    assert findings[0]["severity"] == "High"
    assert "MFA" in findings[0]["issue"]


# 2. Test IAM user with MFA
@mock_aws
def test_iam_user_with_mfa():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="secure-test-user")

    iam_client.create_virtual_mfa_device(
        VirtualMFADeviceName="test-mfa-device"
    )

    iam_client.enable_mfa_device(
        UserName="secure-test-user",
        SerialNumber="arn:aws:iam::123456789012:mfa/test-mfa-device",
        AuthenticationCode1="123456",
        AuthenticationCode2="654321"
    )

    findings = scan_iam_users(iam_client)

    assert findings == []


# 3. Test recently created active access key
@mock_aws
def test_iam_active_access_key():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="access-key-test-user")
    iam_client.create_access_key(
        UserName="access-key-test-user"
    )

    findings = scan_iam_access_keys(iam_client)

    assert len(findings) == 1
    assert findings[0]["service"] == "IAM"
    assert findings[0]["severity"] == "Low"
    assert "Active access key detected" in findings[0]["issue"]


# 4. Test old access key that was never used
@mock_aws
def test_iam_old_never_used_access_key():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="old-key-user")
    iam_client.create_access_key(UserName="old-key-user")

    future_time = datetime.now(timezone.utc) + timedelta(days=120)

    with patch(
        "backend.app.scanners.iam_scanner.datetime"
    ) as mocked_datetime:

        mocked_datetime.now.return_value = future_time

        findings = scan_iam_access_keys(iam_client)

    assert len(findings) == 1
    assert findings[0]["severity"] == "High"
    assert "never been used" in findings[0]["issue"]


# 5. Test access key not used for more than 90 days
@mock_aws
def test_iam_unused_access_key():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="unused-key-user")
    key_response = iam_client.create_access_key(
        UserName="unused-key-user"
    )

    key_id = key_response["AccessKey"]["AccessKeyId"]

    old_date = datetime.now(timezone.utc) - timedelta(days=120)

    with patch.object(
        iam_client,
        "get_access_key_last_used",
        return_value={
            "UserName": "unused-key-user",
            "AccessKeyLastUsed": {
                "LastUsedDate": old_date
            }
        }
    ):
        findings = scan_iam_access_keys(iam_client)

    assert len(findings) == 1
    assert findings[0]["severity"] == "Medium"
    assert "not been used" in findings[0]["issue"]


# 6. Test IAM user pagination
@mock_aws
def test_iam_user_pagination():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="pagination-user-1")
    iam_client.create_user(UserName="pagination-user-2")

    users = iam_client.list_users()["Users"]

    fake_paginator = FakePaginator([
        {"Users": [users[0]]},
        {"Users": [users[1]]}
    ])

    with patch.object(
        iam_client,
        "get_paginator",
        return_value=fake_paginator
    ):
        findings = scan_iam_users(iam_client)

    assert len(findings) == 2

    resources = [finding["resource"] for finding in findings]

    assert "pagination-user-1" in resources
    assert "pagination-user-2" in resources


# 7. Test IAM access key pagination
@mock_aws
def test_iam_access_key_pagination():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    iam_client.create_user(UserName="pagination-key-user")

    iam_client.create_access_key(
        UserName="pagination-key-user"
    )
    iam_client.create_access_key(
        UserName="pagination-key-user"
    )

    keys = iam_client.list_access_keys(
        UserName="pagination-key-user"
    )["AccessKeyMetadata"]

    def fake_get_paginator(operation_name):

        if operation_name == "list_users":
            return FakePaginator([
                {
                    "Users": [
                        {"UserName": "pagination-key-user"}
                    ]
                }
            ])

        if operation_name == "list_access_keys":
            return FakePaginator([
                {"AccessKeyMetadata": [keys[0]]},
                {"AccessKeyMetadata": [keys[1]]}
            ])

        raise ValueError(
            f"Unexpected paginator: {operation_name}"
        )

    with patch.object(
        iam_client,
        "get_paginator",
        side_effect=fake_get_paginator
    ):
        findings = scan_iam_access_keys(iam_client)

    assert len(findings) == 2

    issue_text = " ".join(
        finding["issue"] for finding in findings
    )
    assert "Active access key detected" in issue_text

    assert keys[0]["AccessKeyId"] not in issue_text
    assert keys[1]["AccessKeyId"] not in issue_text



# 8. Test unexpected exception during IAM user scan
@mock_aws
def test_iam_user_unexpected_exception():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    with patch.object(
        iam_client,
        "get_paginator",
        side_effect=RuntimeError("Unexpected test error")
    ):
        findings = scan_iam_users(iam_client)

    assert len(findings) == 1
    assert findings[0]["resource"] == "IAM"
    assert findings[0]["severity"] == "Unknown"
    assert "Unexpected error" in findings[0]["issue"]
    assert "RuntimeError" in findings[0]["issue"]


# 9. Test unexpected exception during access key scan
@mock_aws
def test_iam_access_key_unexpected_exception():
    iam_client = boto3.client("iam", region_name="ap-south-1")

    with patch.object(
        iam_client,
        "get_paginator",
        side_effect=RuntimeError("Unexpected test error")
    ):
        findings = scan_iam_access_keys(iam_client)

    assert len(findings) == 1
    assert findings[0]["resource"] == "IAM"
    assert findings[0]["severity"] == "Unknown"
    assert "Unexpected error" in findings[0]["issue"]
    assert "RuntimeError" in findings[0]["issue"]
