
import json
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from app.modules.agents.network.exceptions import (
    NetworkRepositoryError,
)


class BaseNetworkRepository:
    """Shared network record validation and search contract."""

    def __init__(self):
        self._loaded_records = None
        self._seen_event_ids = {}
        self._data_quality = {
            "malformed_records": 0,
            "duplicates_removed": 0,
            "duplicate_id_conflicts": 0,
            "issues": [],
        }

    def reset_data_quality(self) -> None:
        self._loaded_records = None
        self._seen_event_ids = {}
        self._data_quality = {
            "malformed_records": 0,
            "duplicates_removed": 0,
            "duplicate_id_conflicts": 0,
            "issues": [],
        }

    def get_data_quality(self) -> dict:
        return {
            **self._data_quality,
            "issues": list(self._data_quality["issues"]),
        }

    def _record_issue(self, code: str, record_index: int, detail: str) -> None:
        self._data_quality["malformed_records"] += 1
        self._data_quality["issues"].append({
            "code": code,
            "record_index": record_index,
            "detail": detail,
        })

    def _validate_log(self, log: object, record_index: int):
        if not isinstance(log, dict):
            self._record_issue(
                "not_an_object",
                record_index,
                "Record is not a JSON object",
            )
            return None

        required_fields = (
            "event_id",
            "timestamp",
            "source_ip",
            "destination_ip",
            "destination_port",
        )
        missing = [
            field
            for field in required_fields
            if field not in log or log[field] is None
        ]
        if missing:
            self._record_issue(
                "missing_required_fields",
                record_index,
                f"Missing required fields: {', '.join(missing)}",
            )
            return None

        event_id = log["event_id"]
        if not isinstance(event_id, str) or not event_id.strip():
            self._record_issue(
                "invalid_event_id",
                record_index,
                "event_id must be a non-empty string",
            )
            return None

        timestamp_value = log["timestamp"]
        if not isinstance(timestamp_value, str):
            self._record_issue(
                "invalid_timestamp",
                record_index,
                "timestamp must be an ISO-8601 string",
            )
            return None

        try:
            event_time = datetime.fromisoformat(
                timestamp_value.replace("Z", "+00:00")
            )
        except (TypeError, ValueError) as exc:
            self._record_issue(
                "invalid_timestamp",
                record_index,
                f"timestamp could not be parsed: {timestamp_value}",
            )
            return None

        if event_time.tzinfo is None or event_time.utcoffset() is None:
            self._record_issue(
                "naive_timestamp",
                record_index,
                f"timestamp must include timezone: {timestamp_value}",
            )
            return None

        try:
            ip_address(str(log["source_ip"]))
            ip_address(str(log["destination_ip"]))
        except ValueError:
            self._record_issue(
                "invalid_ip_address",
                record_index,
                "source_ip or destination_ip is invalid",
            )
            return None

        port = log["destination_port"]
        if isinstance(port, bool):
            self._record_issue(
                "invalid_destination_port",
                record_index,
                "destination_port must be an integer from 1 to 65535",
            )
            return None
        if not isinstance(port, int) or not 1 <= port <= 65535:
            self._record_issue(
                "invalid_destination_port",
                record_index,
                "destination_port must be an integer from 1 to 65535",
            )
            return None

        # Validate optional Zeek originator byte count.
        if "orig_bytes" in log:
            orig_bytes = log["orig_bytes"]

            if (
                isinstance(orig_bytes, bool)
                or not isinstance(orig_bytes, int)
                or orig_bytes < 0
            ):
                self._record_issue(
                    "invalid_orig_bytes",
                    record_index,
                    "orig_bytes must be a non-negative integer",
                )
                return None

        normalized = dict(log)
        normalized["source_ip"] = str(log["source_ip"])
        normalized["destination_ip"] = str(log["destination_ip"])
        normalized["destination_port"] = port

        canonical = (
            event_id,
            event_time.isoformat(),
            normalized["source_ip"],
            normalized["destination_ip"],
            port,
            log.get("protocol"),
            log.get("connection_state"),
            log.get("orig_bytes"),
        )
        return normalized, event_time, canonical

    def _ensure_loaded_records(self) -> list:
        if self._loaded_records is not None:
            return self._loaded_records

        self._loaded_records = self._validate_records(self._load_logs())
        return self._loaded_records

    def _load_logs(self) -> list:
        raise NotImplementedError

    def _validate_records(self, records: list) -> list:
        loaded = []
        seen = {}

        for index, log in enumerate(records):
            validated = self._validate_log(log, index)
            if validated is None:
                continue

            normalized, event_time, canonical = validated
            event_id = normalized["event_id"]
            previous = seen.get(event_id)

            if previous is not None:
                if previous == canonical:
                    self._data_quality["duplicates_removed"] += 1
                else:
                    self._data_quality["duplicate_id_conflicts"] += 1
                    self._data_quality["issues"].append({
                        "code": "duplicate_event_id_conflict",
                        "record_index": index,
                        "detail": (
                            f"event_id {event_id} "
                            "has conflicting data"
                        ),
                    })
                continue

            seen[event_id] = canonical
            loaded.append((normalized, event_time))

        self._seen_event_ids = seen
        return loaded

    def _validated_matches(
        self,
        source_ip: str,
        destination_ip: str | None,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:
        if start_time.tzinfo is None or end_time.tzinfo is None:
            raise NetworkRepositoryError(
                "Times must include timezone"
            )
        if start_time.utcoffset() is None or end_time.utcoffset() is None:
            raise NetworkRepositoryError(
                "Times must include timezone"
            )
        if start_time > end_time:
            raise NetworkRepositoryError(
                "start_time must be before end_time"
            )

        try:
            ip_address(source_ip)
            if destination_ip is not None:
                ip_address(destination_ip)
        except ValueError as exc:
            raise NetworkRepositoryError(
                f"Invalid IP address scope: {exc}"
            ) from exc

        matched = []
        start_utc = start_time.astimezone(timezone.utc)
        end_utc = end_time.astimezone(timezone.utc)

        for normalized, event_time in self._ensure_loaded_records():
            event_utc = event_time.astimezone(timezone.utc)
            if (
                normalized["source_ip"] == source_ip
                and (
                    destination_ip is None
                    or normalized["destination_ip"] == destination_ip
                )
                and start_utc <= event_utc < end_utc
            ):
                matched.append(normalized)
        return matched

    def search_connections(
        self,
        source_ip: str,
        destination_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:
        return self._validated_matches(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )


    def search_source_connections(
        self,
        source_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:
        """Find all destinations contacted by one source."""
        return self._validated_matches(
            source_ip=source_ip,
            destination_ip=None,
            start_time=start_time,
            end_time=end_time,
        )


class DummyNetworkRepository(BaseNetworkRepository):
    """Read-only repository for training network logs."""

    def __init__(self, file_path: str | Path):
        super().__init__()
        self.file_path = Path(file_path)

    def _load_logs(self) -> list:
        try:
            with self.file_path.open(
                "r", encoding="utf-8"
            ) as file:
                logs = json.load(file)
        except json.JSONDecodeError as exc:
            raise NetworkRepositoryError(
                f"Network log JSON is invalid: {exc.msg}"
            ) from exc
        except OSError as exc:
            raise NetworkRepositoryError(
                f"Network log file could not be read: {exc}"
            ) from exc

        if not isinstance(logs, list):
            raise NetworkRepositoryError(
                "Network log JSON must contain a top-level list"
            )
        return logs
