
import threading
import time

from fastapi import HTTPException, Request


REQUEST_LIMIT = 5
WINDOW_SECONDS = 60

# Store request counts separately for each client IP.
_request_counts = {}

# Protect shared counters when requests arrive simultaneously.
_rate_limit_lock = threading.Lock()


def check_demo_rate_limit(request: Request):

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    current_time = time.monotonic()

    with _rate_limit_lock:

        # Remove expired entries to prevent unlimited memory growth.
        expired_ips = [
            ip
            for ip, data in _request_counts.items()
            if current_time - data["window_start"] >= WINDOW_SECONDS
        ]

        for ip in expired_ips:
            del _request_counts[ip]

        client_data = _request_counts.get(client_ip)

        # Start a new time window for a new or expired client.
        if (
            client_data is None
            or current_time - client_data["window_start"] >= WINDOW_SECONDS
        ):
            _request_counts[client_ip] = {
                "window_start": current_time,
                "count": 1
            }
            return

        # Reject requests after the allowed limit.
        if client_data["count"] >= REQUEST_LIMIT:

            retry_after = max(
                1,
                int(
                    WINDOW_SECONDS
                    - (current_time - client_data["window_start"])
                )
            )

            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)}
            )

        client_data["count"] += 1