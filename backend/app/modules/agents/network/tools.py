
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

from app.modules.agents.network.repository import (
    BaseNetworkRepository,
)


def _parse_internal_networks(internal_cidr: str):
    """Parse a single CIDR or a comma-separated list of internal CIDRs."""
    entries = [entry.strip() for entry in internal_cidr.split(",")]
    if any(not entry for entry in entries):
        raise ValueError("Internal CIDRs must be non-empty")
    return tuple(ip_network(entry, strict=False) for entry in entries)


def _is_internal(address, networks) -> bool:
    return any(address in network for network in networks)


class NetworkTools:
    """Read-only tools used by the Network Agent."""

    def __init__(self, repository: BaseNetworkRepository):
        self.repository = repository

    def search_network_connections(
        self,
        source_ip: str,
        destination_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:

        # Validate IP addresses before querying
        ip_address(source_ip)
        ip_address(destination_ip)

        return self.repository.search_connections(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

    def get_port_statistics(
        self,
        source_ip: str,
        destination_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> dict:

        events = self.search_network_connections(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        unique_ports = sorted({
            event["destination_port"]
            for event in events
        })

        timestamps = sorted(
            datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )
            for event in events
        )

        first_seen = timestamps[0] if timestamps else None
        last_seen = timestamps[-1] if timestamps else None

        observed_span_seconds = (
            (last_seen - first_seen).total_seconds()
            if first_seen and last_seen
            else None
        )

        return {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "evidence_scope": "source_destination_pair",
            "total_connections": len(events),
            "unique_destination_ports": unique_ports,
            "unique_port_count": len(unique_ports),
            "evidence_ids": [
                event["event_id"] for event in events
            ],
            "first_seen": first_seen.isoformat() if first_seen else None,
            "last_seen": last_seen.isoformat() if last_seen else None,
            "observed_span_seconds": observed_span_seconds,
        }

    def get_host_statistics(
        self,
        source_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> dict:
        ip_address(source_ip)

        events = self.repository.search_source_connections(
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
        )

        destinations = sorted({
            event["destination_ip"]
            for event in events
        })

        return {
            "source_ip": source_ip,
            "evidence_scope": "source_wide",
            "total_connections": len(events),
            "unique_destination_ips": destinations,
            "unique_destination_count": len(destinations),
            "evidence_ids": [
                event["event_id"]
                for event in events
            ],
        }

    def get_connection_statistics(
        self,
        source_ip: str,
        destination_ip: str,
        start_time: datetime,
        end_time: datetime,
    ) -> dict:
        """Summarize connection ports and states using observed logs."""

        events = self.search_network_connections(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        port_counts = {}
        state_counts = {}

        for event in events:
            port = event["destination_port"]
            state = event["connection_state"]

            port_counts[port] = port_counts.get(port, 0) + 1
            state_counts[state] = state_counts.get(state, 0) + 1

        return {
            "total_connections": len(events),
            "port_counts": port_counts,
            "connection_state_counts": state_counts,
            "evidence_scope": "source_destination_pair",
            "evidence_ids": [
                event["event_id"] for event in events
            ],
        }

    
    def get_traffic_rate_statistics(
        self,
        source_ip: str,
        alert_time: datetime,
    ) -> dict:
        """Compare source connection rates in adjacent 5-minute windows."""

        ip_address(source_ip)

        if (
            alert_time.tzinfo is None
            or alert_time.utcoffset() is None
        ):
            raise ValueError("Alert time must include timezone")

        window = timedelta(minutes=5)

        current_start = alert_time - window
        current_end = alert_time

        baseline_start = current_start - window
        baseline_end = current_start

        baseline_events = self.repository.search_source_connections(
            source_ip=source_ip,
            start_time=baseline_start,
            end_time=baseline_end,
        )

        current_events = self.repository.search_source_connections(
            source_ip=source_ip,
            start_time=current_start,
            end_time=current_end,
        )

        baseline_count = len(baseline_events)
        current_count = len(current_events)

        window_minutes = window.total_seconds() / 60

        baseline_rate = baseline_count / window_minutes
        current_rate = current_count / window_minutes

        rate_ratio = (
            current_rate / baseline_rate
            if baseline_rate > 0
            else None
        )

        return {
            "source_ip": source_ip,
            "evidence_scope": "source_wide",
            "window_minutes": window_minutes,
            "baseline_start": baseline_start.isoformat(),
            "baseline_end": baseline_end.isoformat(),
            "current_start": current_start.isoformat(),
            "current_end": current_end.isoformat(),
            "baseline_connections": baseline_count,
            "current_connections": current_count,
            "baseline_rate_per_minute": baseline_rate,
            "current_rate_per_minute": current_rate,
            "rate_ratio": rate_ratio,
            "baseline_evidence_ids": [
                event["event_id"] for event in baseline_events
            ],
            "current_evidence_ids": [
                event["event_id"] for event in current_events
            ],
            "baseline_events": [
                {
                    "event_id": event["event_id"],
                    "timestamp": event["timestamp"],
                    "source_ip": event["source_ip"],
                    "destination_ip": event["destination_ip"],
                    "destination_port": event["destination_port"],
                    "protocol": event.get("protocol"),
                    "connection_state": event.get("connection_state"),
                }
                for event in baseline_events
            ],
            "current_events": [
                {
                    "event_id": event["event_id"],
                    "timestamp": event["timestamp"],
                    "source_ip": event["source_ip"],
                    "destination_ip": event["destination_ip"],
                    "destination_port": event["destination_port"],
                    "protocol": event.get("protocol"),
                    "connection_state": event.get("connection_state"),
                }
                for event in current_events
            ],
        }


    def get_outbound_byte_statistics(
        self,
        source_ip: str,
        alert_time: datetime,
        internal_cidr: str = "192.168.1.0/24",
    ) -> dict:
        """Compare observed outbound originator bytes in adjacent windows."""

        source = ip_address(source_ip)
        internal_networks = _parse_internal_networks(internal_cidr)

        if not _is_internal(source, internal_networks):
            raise ValueError(
                "Source IP must belong to the configured internal network"
            )

        if alert_time.tzinfo is None or alert_time.utcoffset() is None:
            raise ValueError("Alert time must include timezone")

        window = timedelta(minutes=5)
        current_start = alert_time - window
        current_end = alert_time
        baseline_start = current_start - window
        baseline_end = current_start

        def outbound_events(start_time, end_time):
            events = self.repository.search_source_connections(
                source_ip=source_ip,
                start_time=start_time,
                end_time=end_time,
            )
            return [
                event
                for event in events
                if not _is_internal(ip_address(event["destination_ip"]), internal_networks)
            ]

        baseline_events = outbound_events(baseline_start, baseline_end)
        current_events = outbound_events(current_start, current_end)

        def summarize(events):
            known_events = [
                event for event in events
                if isinstance(event.get("orig_bytes"), int)
                and not isinstance(event.get("orig_bytes"), bool)
                and event["orig_bytes"] >= 0
            ]

            total_bytes = sum(
                event["orig_bytes"] for event in known_events
            )

            return {
                "bytes": total_bytes,
                "connection_count": len(events),
                "measured_connection_count": len(known_events),
                "missing_bytes_count": len(events) - len(known_events),
                "evidence_ids": [
                    event["event_id"] for event in events
                ],
            }

        baseline = summarize(baseline_events)
        current = summarize(current_events)

        complete_data = (
            baseline["missing_bytes_count"] == 0
            and current["missing_bytes_count"] == 0
        )

        volume_ratio = (
            current["bytes"] / baseline["bytes"]
            if complete_data and baseline["bytes"] > 0
            else None
        )

        return {
            "source_ip": source_ip,
            "internal_cidr": ",".join(str(network) for network in internal_networks),
            "evidence_scope": "source_external_destinations",
            "window_minutes": 5.0,
            "baseline_start": baseline_start.isoformat(),
            "baseline_end": baseline_end.isoformat(),
            "current_start": current_start.isoformat(),
            "current_end": current_end.isoformat(),
            "baseline_outbound_bytes": baseline["bytes"],
            "current_outbound_bytes": current["bytes"],
            "volume_ratio": volume_ratio,
            "complete_byte_data": complete_data,
            "baseline_connection_count": baseline["connection_count"],
            "current_connection_count": current["connection_count"],
            "baseline_missing_bytes_count": baseline["missing_bytes_count"],
            "current_missing_bytes_count": current["missing_bytes_count"],
            "baseline_evidence_ids": baseline["evidence_ids"],
            "current_evidence_ids": current["evidence_ids"],
            "baseline_events": baseline_events,
            "current_events": current_events,
        }

    def get_internal_lateral_statistics(
        self,
        source_ip: str,
        alert_time: datetime,
        internal_cidr: str = "192.168.1.0/24",
    ) -> dict:
        """Summarize internal SMB/RDP connections in the preceding 5 minutes."""

        source = ip_address(source_ip)
        internal_networks = _parse_internal_networks(internal_cidr)

        if not _is_internal(source, internal_networks):
            raise ValueError(
                "Source IP must belong to the configured internal network"
            )

        if alert_time.tzinfo is None or alert_time.utcoffset() is None:
            raise ValueError("Alert time must include timezone")

        start_time = alert_time - timedelta(minutes=5)
        end_time = alert_time
        relevant_ports = {445, 3389}

        source_events = self.repository.search_source_connections(
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
        )

        internal_events = [
            event
            for event in source_events
            if _is_internal(ip_address(event["destination_ip"]), internal_networks)
            and event["destination_ip"] != source_ip
            and event["destination_port"] in relevant_ports
            and event["protocol"].lower() == "tcp"
        ]

        destination_ips = sorted({
            event["destination_ip"] for event in internal_events
        })

        port_counts = {
            str(port): sum(
                event["destination_port"] == port
                for event in internal_events
            )
            for port in sorted(relevant_ports)
        }

        state_counts = {}
        for event in internal_events:
            state = event["connection_state"]
            state_counts[state] = state_counts.get(state, 0) + 1

        return {
            "source_ip": source_ip,
            "internal_cidr": ",".join(str(network) for network in internal_networks),
            "evidence_scope": "source_internal_smb_rdp",
            "window_minutes": 5.0,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "connection_count": len(internal_events),
            "unique_internal_destination_count": len(destination_ips),
            "unique_internal_destination_ips": destination_ips,
            "destination_port_counts": port_counts,
            "connection_state_counts": dict(sorted(state_counts.items())),
            "evidence_ids": [
                event["event_id"] for event in internal_events
            ],
            "events": internal_events,
        }
