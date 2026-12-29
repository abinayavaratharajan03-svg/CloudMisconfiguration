
from sqlalchemy import inspect, text

from backend.app.db.database import Base, engine
from backend.app.models.scan_result import ScanResult


def initialize_database():

    # Create missing database tables
    Base.metadata.create_all(bind=engine)

    # Inspect existing table columns
    inspector = inspect(engine)

    if "scan_results" in inspector.get_table_names():

        columns = [
            column["name"]
            for column in inspector.get_columns("scan_results")
        ]

        # Safely add source column to existing databases
        if "source" not in columns:

            with engine.begin() as connection:

                connection.execute(
                    text(
                        """
                        ALTER TABLE scan_results
                        ADD COLUMN source VARCHAR(20)
                        NOT NULL DEFAULT 'unknown'
                        """
                    )
                )

            print("Source column added successfully.")

        else:
            print("Source column already exists.")

    print("Database tables initialized successfully!")


if __name__ == "__main__":
    initialize_database()
