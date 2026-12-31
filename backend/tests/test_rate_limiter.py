
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from backend.app.services import rate_limiter


@pytest.fixture(autouse=True)
def clear_rate_limit_state():
    with rate_limiter._rate_limit_lock:
        rate_limiter._request_counts.clear()

    yield

    with rate_limiter._rate_limit_lock:
        rate_limiter._request_counts.clear()


def make_request(ip_address):
    scope = {
        "type": "http",
        "client": (ip_address, 12345),
        "method": "POST",
        "path": "/api/local-scan/s3"
    }

    return Request(scope)


# 1. First five requests should be allowed.
def test_rate_limit_allows_five_requests():

    request = make_request("127.0.0.1")

    for _ in range(5):
        rate_limiter.check_demo_rate_limit(request)

    assert rate_limiter._request_counts["127.0.0.1"]["count"] == 5


# 2. Sixth request should return HTTP 429.
def test_rate_limit_blocks_sixth_request():

    request = make_request("127.0.0.1")

    for _ in range(5):
        rate_limiter.check_demo_rate_limit(request)

    with pytest.raises(HTTPException) as exc_info:
        rate_limiter.check_demo_rate_limit(request)

    assert exc_info.value.status_code == 429
    assert exc_info.value.detail == (
        "Rate limit exceeded. Try again later."
    )
    assert "Retry-After" in exc_info.value.headers


# 3. Different IP addresses should have separate limits.
def test_rate_limit_is_separate_for_each_ip():

    first_ip = make_request("127.0.0.1")
    second_ip = make_request("192.168.1.10")

    for _ in range(5):
        rate_limiter.check_demo_rate_limit(first_ip)

    # The second IP should still be allowed.
    rate_limiter.check_demo_rate_limit(second_ip)

    assert rate_limiter._request_counts["127.0.0.1"]["count"] == 5
    assert rate_limiter._request_counts["192.168.1.10"]["count"] == 1


# 4. Rate limit should reset after 60 seconds.
def test_rate_limit_resets_after_window(monkeypatch):

    current_time = [100.0]

    monkeypatch.setattr(
        rate_limiter.time,
        "monotonic",
        lambda: current_time[0]
    )

    request = make_request("127.0.0.1")

    for _ in range(5):
        rate_limiter.check_demo_rate_limit(request)

    # Move time forward by 60 seconds.
    current_time[0] += 60


    # A new request should be allowed.
    rate_limiter.check_demo_rate_limit(request)

    assert rate_limiter._request_counts["127.0.0.1"]["count"] == 1
