
import json
from datetime import datetime, timedelta, timezone

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
)

from app.modules.agents.network.elastic_repository import (
    ElasticNetworkRepository,
    build_connection_query,
    normalize_connection,
)


def main() -> None:

    with ElasticsearchClient() as client:

        # Discover a real connection.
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
                                "exists": {
                                    "field": "source.ip"
                                }
                            },
                            {
                                "exists": {
                                    "field": "destination.ip"
                                }
                            },
                            {
                                "range": {
                                    "destination.port": {
                                        "gte": 1,
                                        "lte": 65535,
                                    }
                                }
                            },
                        ]
                    }
                },
            }
        )

        hits = response["hits"]["hits"]

        if not hits:
            raise RuntimeError(
                "No connection logs found for testing."
            )

        sample = normalize_connection(hits[0])

        source_ip = sample["source_ip"]
        destination_ip = sample["destination_ip"]

        event_time = datetime.fromisoformat(
            sample["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        start_time = event_time - timedelta(minutes=5)
        end_time = event_time + timedelta(seconds=1)

        repository = ElasticNetworkRepository(
            client=client
        )

        print("=" * 60)
        print("ELASTIC NETWORK REPOSITORY TEST")
        print("=" * 60)

        print(f"Source IP:      {source_ip}")
        print(f"Destination IP: {destination_ip}")
        print(f"Start time:     {start_time}")
        print(f"End time:       {end_time}")

        # Test 1: Source connections.
        repository.reset_data_quality()

        source_connections = (
            repository.search_source_connections(
                source_ip=source_ip,
                start_time=start_time,
                end_time=end_time,
            )
        )

        print("\nTEST 1: Source Connections")
        print(f"Retrieved: {len(source_connections)}")

        assert source_connections

        assert all(
            event["source_ip"] == source_ip
            for event in source_connections
        )

        source_ids = [
            event["event_id"]
            for event in source_connections
        ]

        assert len(source_ids) == len(set(source_ids))

        for event in source_connections:
            timestamp = datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )

            assert start_time <= timestamp < end_time

        print("[PASS] Source connection search")

        print("\nData Quality:")
        print(json.dumps(
            repository.get_data_quality(),
            indent=4,
        ))

        # Test 2: Source and destination connections.
        repository.reset_data_quality()

        pair_connections = repository.search_connections(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
        )

        print("\nTEST 2: Source and Destination")
        print(f"Retrieved: {len(pair_connections)}")

        assert pair_connections

        assert all(
            event["source_ip"] == source_ip
            and event["destination_ip"] == destination_ip
            for event in pair_connections
        )

        print("[PASS] Source and destination search")

        # Test 3: Compare server count and returned records.
        count_query = build_connection_query(
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
            size=0,
        )

        count_response = client.search(
            query=count_query
        )

        total = count_response["hits"]["total"]

        assert total["relation"] == "eq"

        print("\nTEST 3: Result Completeness")
        print(f"Server documents: {total['value']}")
        print(f"Validated events: {len(source_connections)}")

        assert len(source_connections) <= total["value"]

        if len(source_connections) == total["value"]:
            print("[PASS] All matching records retained")
        else:
            print(
                "[REVIEW] Counts differ. Check data quality "
                "and whether new logs arrived between searches."
            )

        # Test 4: Adjacent time windows.
        repository.reset_data_quality()

        midpoint = start_time + (
            end_time - start_time
        ) / 2

        first_window = (
            repository.search_source_connections(
                source_ip=source_ip,
                start_time=start_time,
                end_time=midpoint,
            )
        )

        second_window = (
            repository.search_source_connections(
                source_ip=source_ip,
                start_time=midpoint,
                end_time=end_time,
            )
        )

        first_ids = {
            event["event_id"]
            for event in first_window
        }

        second_ids = {
            event["event_id"]
            for event in second_window
        }

        assert not first_ids.intersection(second_ids)

        print("\nTEST 4: Adjacent Time Windows")
        print(f"First window:  {len(first_window)}")
        print(f"Second window: {len(second_window)}")
        print("[PASS] No duplicate events across windows")

        print("\nFinal Data Quality:")
        print(json.dumps(
            repository.get_data_quality(),
            indent=4,
        ))

        print("\nSample Validated Event:")
        print(json.dumps(
            source_connections[0],
            indent=4,
        ))

        print("\n" + "=" * 60)
        print("ALL REPOSITORY ASSERTIONS PASSED")
        print("=" * 60)


if __name__ == "__main__":
    main()
