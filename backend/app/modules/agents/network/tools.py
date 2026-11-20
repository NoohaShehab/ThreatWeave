
from datetime import datetime
from ipaddress import ip_address

from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)


class NetworkTools:
    """Read-only tools used by the Network Agent."""

    def __init__(self, repository: DummyNetworkRepository):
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
            "evidence_ids": [
                event["event_id"] for event in events
            ],
        }
