
import json
from datetime import datetime
from pathlib import Path


class DummyNetworkRepository:
    """Read-only repository for training network logs."""

    def __init__(self, file_path: str | Path):
        self.file_path = Path(file_path)

    def search_connections(
        self,
        source_ip: str,
        destination_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:

        if start_time.tzinfo is None or end_time.tzinfo is None:
            raise ValueError("Times must include timezone")

        if start_time > end_time:
            raise ValueError("start_time must be before end_time")

        with self.file_path.open(
            "r", encoding="utf-8"
        ) as file:
            logs = json.load(file)

        matched = []

        for log in logs:
            event_time = datetime.fromisoformat(
                log["timestamp"].replace("Z", "+00:00")
            )

            if (
                log["source_ip"] == source_ip
                and log["destination_ip"] == destination_ip
                and start_time <= event_time <= end_time
            ):
                matched.append(log)

        return matched


    def search_source_connections(
        self,
        source_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:
        """Find all destinations contacted by one source."""

        if start_time.tzinfo is None or end_time.tzinfo is None:
            raise ValueError("Times must include timezone")

        if start_time > end_time:
            raise ValueError("start_time must be before end_time")

        with self.file_path.open("r", encoding="utf-8") as file:
            logs = json.load(file)

        matched = []

        for log in logs:
            event_time = datetime.fromisoformat(
                log["timestamp"].replace("Z", "+00:00")
            )

            if (
                log["source_ip"] == source_ip
                and start_time <= event_time <= end_time
            ):
                matched.append(log)

        return matched
