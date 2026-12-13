
import json
from datetime import datetime, timedelta, timezone

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
)

from app.modules.agents.network.elastic_repository import (
    ElasticNetworkRepository,
    normalize_connection,
)

from app.modules.agents.network.tools import NetworkTools


def print_result(name, result):
    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)
    print(json.dumps(result, indent=4, default=str))


def main() -> None:

    with ElasticsearchClient() as client:

        # Discover a real Tailscale connection.
        response = client.search(
            query={
                "size": 1,
                "sort": [
                    {"@timestamp": "desc"}
                ],
                "query": {
                    "bool": {
                        "filter": [
                            {
                                "term": {
                                    "event.dataset.keyword":
                                        "zeek.connection"
                                }
                            },
                            {
                                "term": {
                                    "source.ip": "100.90.215.105"
                                }
                            },
                            {
                                "exists": {
                                    "field": "destination.ip"
                                }
                            }
                        ]
                    }
                }
            }
        )

        hits = response["hits"]["hits"]

        if not hits:
            raise RuntimeError(
                "No matching real network connections found"
            )

        sample = normalize_connection(hits[0])

        source_ip = sample["source_ip"]
        destination_ip = sample["destination_ip"]

        event_time = datetime.fromisoformat(
            sample["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        alert_time = event_time + timedelta(seconds=1)

        start_time = alert_time - timedelta(minutes=5)
        end_time = alert_time

        # Test-only network scope.
        internal_cidr = "100.64.0.0/10"

        repository = ElasticNetworkRepository(
            client=client
        )

        tools = NetworkTools(repository)

        print("=" * 60)
        print("THREATWEAVE - REAL NETWORK TOOLS TEST")
        print("=" * 60)

        print(f"Source IP:      {source_ip}")
        print(f"Destination IP: {destination_ip}")
        print(f"Alert time:     {alert_time}")
        print(f"Internal CIDR:  {internal_cidr}")

        # 1. Search connections
        events = tools.search_network_connections(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        assert events

        assert all(
            event["source_ip"] == source_ip
            and event["destination_ip"] == destination_ip
            for event in events
        )

        print_result(
            "TEST 1 - Search Network Connections",
            {
                "total_connections": len(events),
                "sample_event": events[0],
            },
        )

        # 2. Port statistics
        port_stats = tools.get_port_statistics(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        assert port_stats["unique_port_count"] == len(
            port_stats["unique_destination_ports"]
        )

        print_result(
            "TEST 2 - Port Statistics",
            port_stats,
        )

        # 3. Host statistics
        host_stats = tools.get_host_statistics(
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
        )

        assert host_stats["unique_destination_count"] >= 1

        print_result(
            "TEST 3 - Host Statistics",
            host_stats,
        )

        # 4. Connection statistics
        connection_stats = tools.get_connection_statistics(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        assert sum(
            connection_stats["port_counts"].values()
        ) == connection_stats["total_connections"]

        assert sum(
            connection_stats[
                "connection_state_counts"
            ].values()
        ) == connection_stats["total_connections"]

        print_result(
            "TEST 4 - Connection Statistics",
            connection_stats,
        )

        # 5. Traffic rate statistics
        traffic_stats = tools.get_traffic_rate_statistics(
            source_ip=source_ip,
            alert_time=alert_time,
        )

        assert not set(
            traffic_stats["baseline_evidence_ids"]
        ).intersection(
            traffic_stats["current_evidence_ids"]
        )

        print_result(
            "TEST 5 - Traffic Rate Statistics",
            {
                key: value
                for key, value in traffic_stats.items()
                if key not in (
                    "baseline_events",
                    "current_events",
                )
            },
        )

        # 6. Outbound byte statistics
        byte_stats = tools.get_outbound_byte_statistics(
            source_ip=source_ip,
            alert_time=alert_time,
            internal_cidr=internal_cidr,
        )

        assert byte_stats["baseline_outbound_bytes"] >= 0
        assert byte_stats["current_outbound_bytes"] >= 0

        if not byte_stats["complete_byte_data"]:
            assert byte_stats["volume_ratio"] is None

        print_result(
            "TEST 6 - Outbound Byte Statistics",
            {
                key: value
                for key, value in byte_stats.items()
                if key not in (
                    "baseline_events",
                    "current_events",
                )
            },
        )

        # 7. Internal lateral movement statistics
        lateral_stats = tools.get_internal_lateral_statistics(
            source_ip=source_ip,
            alert_time=alert_time,
            internal_cidr=internal_cidr,
        )

        assert sum(
            lateral_stats[
                "destination_port_counts"
            ].values()
        ) == lateral_stats["connection_count"]

        print_result(
            "TEST 7 - Internal Lateral Statistics",
            {
                key: value
                for key, value in lateral_stats.items()
                if key != "events"
            },
        )

        print_result(
            "Repository Data Quality",
            repository.get_data_quality(),
        )

        print("\n" + "=" * 60)
        print("ALL 7 NETWORK TOOL ASSERTIONS PASSED")
        print("=" * 60)


if __name__ == "__main__":
    main()
