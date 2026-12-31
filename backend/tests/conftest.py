
import os

# Enable live AWS routes only during automated tests.
os.environ["ENABLE_LIVE_AWS_SCANS"] = "true"
