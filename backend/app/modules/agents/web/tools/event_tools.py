
from datetime import datetime, timezone
from ipaddress import ip_address, AddressValueError
from urllib.parse import urlsplit

from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
from app.schemas.alerts import AlertSchema

def _validate_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _parse_datetime(value: str | datetime) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("Invalid datetime format.")

    if not isinstance(value, datetime):
        raise ValueError("Datetime must be a string or datetime object.")

    if value.tzinfo is None:
        raise ValueError("Datetime must include a timezone.")
    return value.astimezone(timezone.utc)


def _get_event_timestamp(event: dict) -> datetime | None:
    try:
        return _parse_datetime(event.get("timestamp"))
    except (ValueError, AttributeError):
        return None


# -------------------------
# 1. Get Event by ID
# -------------------------

def get_event_by_id(event_id: str) -> dict | None:
    event_id = _validate_text(event_id, "event_id")

    matches = [
        event for event in DUMMY_HTTP_EVENTS
        if isinstance(event, dict)
        and event.get("event_id") == event_id
    ]

    if len(matches) > 1:
        raise ValueError(f"Duplicate event ID: {event_id}")

    return matches[0] if matches else None


# -------------------------
# 2. Get Multiple Events by IDs
# -------------------------

def get_events_by_ids(event_ids: list[str]) -> dict:
    if not isinstance(event_ids, list):
        raise ValueError("event_ids must be a list.")

    validated_ids = []

    for event_id in event_ids:
        validated_ids.append(_validate_text(event_id, "event_id"))

    # Remove duplicate requested IDs while preserving order
    validated_ids = list(dict.fromkeys(validated_ids))

    events = []
    missing_ids = []

    for event_id in validated_ids:
        event = get_event_by_id(event_id)

        if event is None:
            missing_ids.append(event_id)
        else:
            events.append(event)

    return {
        "events": events,
        "missing_ids": missing_ids
    }


# -------------------------
# 3. Get Events by Source IP
# -------------------------

def get_events_by_source_ip(source_ip: str) -> list[dict]:
    source_ip = _validate_text(source_ip, "source_ip")

    try:
        requested_ip = ip_address(source_ip)
    except ValueError:
        raise ValueError("Invalid source IP address.")

    results = []

    for event in DUMMY_HTTP_EVENTS:
        if not isinstance(event, dict):
            continue

        try:
            event_ip = ip_address(event.get("source_ip", ""))
        except ValueError:
            continue

        if event_ip == requested_ip:
            results.append(event)

    return sorted(
        results,
        key=lambda event: _get_event_timestamp(event) or datetime.min.replace(tzinfo=timezone.utc)
    )


# -------------------------
# 4. Get Events by Endpoint
# -------------------------

def get_events_by_endpoint(endpoint: str) -> list[dict]:
    endpoint = _validate_text(endpoint, "endpoint")

    path = urlsplit(endpoint).path

    if not path.startswith("/"):
        raise ValueError("Endpoint must start with '/'.")

    results = []

    for event in DUMMY_HTTP_EVENTS:
        if not isinstance(event, dict):
            continue

        request = event.get("request")

        if not isinstance(request, dict):
            continue

        url = request.get("url")

        if not isinstance(url, str):
            continue

        event_path = urlsplit(url).path

        if event_path == path:
            results.append(event)

    return results


# -------------------------
# 5. Get Events by Time Range
# -------------------------

def get_events_by_time_range(
    start_time: str | datetime,
    end_time: str | datetime
) -> list[dict]:

    start = _parse_datetime(start_time)
    end = _parse_datetime(end_time)

    if start > end:
        raise ValueError("start_time cannot be after end_time.")

    results = []

    for event in DUMMY_HTTP_EVENTS:
        if not isinstance(event, dict):
            continue

        timestamp = _get_event_timestamp(event)

        if timestamp is None:
            continue

        if start <= timestamp <= end:
            results.append(event)

    return sorted(
        results,
        key=lambda event: _get_event_timestamp(event)
    )


# -------------------------
# 6. Get Events by Target
# -------------------------

def get_events_by_target(target: str) -> list[dict]:
    target = _validate_text(target, "target")

    return [
        event for event in DUMMY_HTTP_EVENTS
        if isinstance(event, dict)
        and event.get("target") == target
    ]


# -------------------------
# 7. Get Related Events for an Alert
# -------------------------

def get_related_events(alert: AlertSchema) -> list[dict]:
    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    evidence_ids = {
        item for item in alert.evidence
        if isinstance(item, str)
    }

    source_ip = str(alert.source.ip)
    target = alert.target.asset

    related_events = []

    for event in DUMMY_HTTP_EVENTS:
        if not isinstance(event, dict):
            continue

        # Events explicitly referenced by the alert
        if event.get("event_id") in evidence_ids:
            related_events.append(event)
            continue

        # Events from the same source and target
        if (
            event.get("source_ip") == source_ip
            and (target is None or event.get("target") == target)
        ):
            related_events.append(event)

    return sorted(
        related_events,
        key=lambda event: _get_event_timestamp(event)
        or datetime.min.replace(tzinfo=timezone.utc)
    )
