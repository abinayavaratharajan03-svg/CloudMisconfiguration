
from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.sql import func

from backend.app.db.database import Base


class ScanResult(Base):

    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)

    resource = Column(String(255), nullable=False)

    service = Column(String(50), nullable=False)

    issue = Column(Text, nullable=False)

    severity = Column(String(50), nullable=False)

    status = Column(String(100), nullable=True)

    risk_score = Column(Integer, nullable=True)

    risk_level = Column(String(50), nullable=True)

    source = Column(
        String(20),
        nullable=False,
        default="unknown",
        server_default="unknown"
    )

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )
