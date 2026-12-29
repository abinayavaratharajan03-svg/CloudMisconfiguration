
import re

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator
)

from typing import Optional, List
from datetime import datetime


# Individual finding response
class FindingResponse(BaseModel):

    resource: str = Field(min_length=1)
    service: str = Field(min_length=1)
    issue: str = Field(min_length=1)
    severity: str = Field(min_length=1)

    status: Optional[str] = None

    risk_score: Optional[int] = Field(default=None, ge=0, le=100)
    risk_level: Optional[str] = None

    source: str = "unknown"

    created_at: Optional[datetime] = None

    # Hide AWS access key identifiers in every API response.
    # Also protects older records already saved in the database.
    @field_validator("issue")
    @classmethod
    def redact_access_key_ids(cls, value):

        return re.sub(
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
            "[REDACTED]",
            value
        )

    model_config = ConfigDict(from_attributes=True)


# Complete scan response
class ScanResponse(BaseModel):

    message: str = Field(min_length=1)

    total_findings: int = Field(ge=0)

    findings: List[FindingResponse]
