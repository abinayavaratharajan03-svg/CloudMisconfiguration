
import os
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

APP_NAME = os.getenv(
    "APP_NAME",
    "Cloud Misconfiguration Detection System"
)

APP_VERSION = os.getenv(
    "APP_VERSION",
    "1.0.0"
)

AWS_REGION = os.getenv(
    "AWS_REGION",
    "ap-south-1"
)

SCAN_MODE = "read-only"

SUPPORTED_SERVICES = [
    "S3",
    "IAM"
]

RISK_LEVELS = [
    "Critical",
    "High",
    "Medium",
    "Low"
]

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "sqlite:///./cloud_misconfiguration.db"
)
