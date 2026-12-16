
from typing import Any
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
from urllib.parse import urlsplit

from app.schemas.alerts import AlertSchema


# Event correlation configuration
CORRELATION_WINDOW_MINUTES = 5
MAX_RELATED_EVENTS = 100


def _get_source(source_events: list[dict] | None) -> list[dict]:
    # Real data only: no implicit dummy/event-fixture fallback. Callers
    # must supply events explicitly (tests may pass their own fixtures);
    # an omitted source means no events, never substitute data.
    source = [] if source_events is None else source_events

    if not isinstance(source, list):
        raise ValueError("source_events must be a list.")

    return [event for event in source if isinstance(event, dict)]


def _validate_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")

    return value.strip()


def _parse_datetime(value: str | datetime) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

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


def get_event_by_id(
    event_id: str,
    source_events: list[dict] | None = None,
) -> dict | None:
    event_id = _validate_text(event_id, "event_id")
    events = _get_source(source_events)

    matches = [
        event for event in events
        if event.get("event_id") == event_id
    ]

    if len(matches) > 1:
        raise ValueError(f"Duplicate event ID: {event_id}")

    return matches[0] if matches else None


def get_events_by_ids(
    event_ids: list[str],
    source_events: list[dict] | None = None,
) -> dict:
    if not isinstance(event_ids, list):
        raise ValueError("event_ids must be a list.")

    validated_ids = [
        _validate_text(event_id, "event_id")
        for event_id in event_ids
    ]

    validated_ids = list(dict.fromkeys(validated_ids))
    events = _get_source(source_events)

    events_by_id = {}

    for event in events:
        event_id = event.get("event_id")

        if isinstance(event_id, str):
            if event_id in events_by_id:
                raise ValueError(f"Duplicate event ID: {event_id}")

            events_by_id[event_id] = event

    matched = []
    missing = []

    for event_id in validated_ids:
        event = events_by_id.get(event_id)

        if event is None:
            missing.append(event_id)
        else:
            matched.append(event)

    return {
        "events": matched,
        "missing_ids": missing,
    }


def get_events_by_source_ip(
    source_ip: str,
    source_events: list[dict] | None = None,
) -> list[dict]:
    source_ip = _validate_text(source_ip, "source_ip")

    try:
        requested_ip = ip_address(source_ip)
    except ValueError:
        raise ValueError("Invalid source IP address.")

    results = []

    for event in _get_source(source_events):
        try:
            event_ip = ip_address(event.get("source_ip", ""))
        except ValueError:
            continue

        if event_ip == requested_ip:
            results.append(event)

    return sorted(
        results,
        key=lambda event: (
            _get_event_timestamp(event)
            or datetime.min.replace(tzinfo=timezone.utc)
        ),
    )


def get_events_by_endpoint(
    endpoint: str,
    source_events: list[dict] | None = None,
) -> list[dict]:
    endpoint = _validate_text(endpoint, "endpoint")
    path = urlsplit(endpoint).path

    if not path.startswith("/"):
        raise ValueError("Endpoint must start with '/'.")

    results = []

    for event in _get_source(source_events):
        request = event.get("request")

        if not isinstance(request, dict):
            continue

        url = request.get("url")

        if not isinstance(url, str):
            continue

        if urlsplit(url).path == path:
            results.append(event)

    return results


def get_events_by_time_range(
    start_time: str | datetime,
    end_time: str | datetime,
    source_events: list[dict] | None = None,
) -> list[dict]:
    start = _parse_datetime(start_time)
    end = _parse_datetime(end_time)

    if start > end:
        raise ValueError("start_time cannot be after end_time.")

    results = []

    for event in _get_source(source_events):
        timestamp = _get_event_timestamp(event)

        if timestamp is not None and start <= timestamp <= end:
            results.append(event)

    return sorted(
        results,
        key=lambda event: _get_event_timestamp(event),
    )


def get_events_by_target(
    target: str,
    source_events: list[dict] | None = None,
) -> list[dict]:
    target = _validate_text(target, "target")

    return [
        event
        for event in _get_source(source_events)
        if event.get("target") == target
    ]


def _matches_source_ip(
    event_source_ip: Any,
    alert_source_ip: Any,
) -> bool:
    if event_source_ip is None or alert_source_ip is None:
        return False
    event_str = str(event_source_ip).strip()
    alert_str = str(alert_source_ip).strip()
    if not event_str or not alert_str:
        return False
    if event_str == alert_str:
        return True
    try:
        return ip_address(event_str) == ip_address(alert_str)
    except ValueError:
        return False


def _matches_target(alert: AlertSchema, event: dict) -> bool:
    alert_target = getattr(alert, "target", None)
    if alert_target is None:
        return True

    alert_ip = str(alert_target.ip) if getattr(alert_target, "ip", None) is not None else None
    alert_asset = alert_target.asset if getattr(alert_target, "asset", None) is not None else None

    # Missing target on alert: no target filter
    if alert_ip is None and alert_asset is None:
        return True

    event_target = event.get("target")
    event_target_ip = event.get("target_ip") or event.get("destination_ip")
    event_target_asset = event.get("target_asset")

    event_target_id = None
    if isinstance(event_target, dict):
        if not event_target_ip and event_target.get("ip"):
            event_target_ip = event_target.get("ip")
        if not event_target_asset and event_target.get("asset"):
            event_target_asset = event_target.get("asset")
    elif isinstance(event_target, str):
        event_target_id = event_target.strip()

    event_ips = set()
    event_assets = set()

    if event_target_ip and isinstance(event_target_ip, str):
        try:
            event_ips.add(str(ip_address(event_target_ip.strip())))
        except ValueError:
            pass

    if event_target_asset and isinstance(event_target_asset, str):
        event_assets.add(event_target_asset.strip())

    if event_target_id:
        try:
            event_ips.add(str(ip_address(event_target_id)))
        except ValueError:
            event_assets.add(event_target_id)

    # Reject if event target explicitly conflicts with alert target
    if alert_ip is not None and event_ips:
        if alert_ip not in event_ips:
            return False

    if alert_asset is not None and event_assets:
        if alert_asset not in event_assets:
            return False

    # Check match against available alert target fields
    matched = False
    if alert_ip is not None and alert_ip in event_ips:
        matched = True
    if alert_asset is not None and alert_asset in event_assets:
        matched = True
    if event_target_id:
        if alert_asset is not None and event_target_id == alert_asset:
            matched = True
        if alert_ip is not None and event_target_id == alert_ip:
            matched = True

    return matched


def get_related_events(
    alert: AlertSchema,
    source_events: list[dict] | None = None,
) -> list[dict]:
    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    events = _get_source(source_events)

    alert_timestamp = _parse_datetime(alert.timestamp)

    time_delta = timedelta(
        minutes=CORRELATION_WINDOW_MINUTES
    )

    window_start = alert_timestamp - time_delta
    window_end = alert_timestamp + time_delta

    # Support both string evidence IDs and dict references
    # ({index/data_stream, doc_id, ...}) within the same alert.
    evidence_priority: dict[str, int] = {}
    dict_refs: list[tuple[int, str, str | None]] = []
    for order, item in enumerate(getattr(alert, "evidence", None) or []):
        if isinstance(item, str):
            if item:
                evidence_priority.setdefault(item, order)
        elif isinstance(item, dict):
            doc_id = None
            for key in ("doc_id", "_id", "event_id", "id"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    doc_id = value.strip()
                    break
            if doc_id is None:
                continue
            ref_index = None
            for key in ("index", "_index", "data_stream"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    ref_index = value.strip()
                    break
            dict_refs.append((order, doc_id, ref_index))
            evidence_priority.setdefault(doc_id, order)

    explicit_events: list[tuple[int, dict]] = []
    correlated_events = []

    seen_ids = set()
    seen_objects = set()
    seen_doc_keys = set()

    for event in events:
        event_id = event.get("event_id")

        # Skip duplicate event IDs / duplicate ES documents.
        if isinstance(event_id, str):
            if event_id in seen_ids:
                continue
        else:
            object_identity = id(event)

            if object_identity in seen_objects:
                continue

        event_doc_id = event.get("doc_id") or event.get("_id")
        event_index = event.get("index") or event.get("_index")
        doc_key = None
        if isinstance(event_index, str) and isinstance(event_doc_id, str):
            doc_key = (event_index, event_doc_id)
            if doc_key in seen_doc_keys:
                continue

        explicit_order = None
        if isinstance(event_id, str) and event_id in evidence_priority:
            explicit_order = evidence_priority[event_id]
        else:
            candidates = {
                value
                for value in (event_id, event_doc_id)
                if isinstance(value, str)
            }
            for ref_order, ref_id, ref_index in dict_refs:
                if ref_id not in candidates:
                    continue
                if (
                    ref_index is not None
                    and isinstance(event_index, str)
                    and event_index != ref_index
                ):
                    continue
                explicit_order = ref_order
                break

        if explicit_order is not None:
            if isinstance(event_id, str):
                seen_ids.add(event_id)
            if doc_key is not None:
                seen_doc_keys.add(doc_key)
            explicit_events.append((explicit_order, event))
            continue

        alert_source_ip = (
            alert.source.ip if getattr(alert, "source", None) is not None else None
        )
        if not _matches_source_ip(event.get("source_ip"), alert_source_ip):
            continue

        if not _matches_target(alert, event):
            continue

        event_timestamp = _get_event_timestamp(event)

        # Correlated events require a valid timestamp.
        if event_timestamp is None:
            continue

        if not window_start <= event_timestamp <= window_end:
            continue

        if isinstance(event_id, str):
            seen_ids.add(event_id)
        else:
            seen_objects.add(id(event))
        if doc_key is not None:
            seen_doc_keys.add(doc_key)

        distance = abs(
            (event_timestamp - alert_timestamp).total_seconds()
        )

        correlated_events.append(
            (distance, event_timestamp, event)
        )

    # Explicit evidence keeps its original evidence order.
    explicit_events.sort(key=lambda item: item[0])

    # Select correlated events closest to the alert first.
    correlated_events.sort(
        key=lambda item: (item[0], item[1])
    )

    selected_events = [
        event for _, event in explicit_events[:MAX_RELATED_EVENTS]
    ]

    remaining_slots = MAX_RELATED_EVENTS - len(selected_events)

    if remaining_slots > 0:
        selected_events.extend(
            event
            for _, _, event in correlated_events[:remaining_slots]
        )

    # Return the selected events chronologically.
    return sorted(
        selected_events,
        key=lambda event: (
            _get_event_timestamp(event)
            or datetime.min.replace(tzinfo=timezone.utc)
        ),
    )
