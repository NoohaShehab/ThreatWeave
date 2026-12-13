
import json
from datetime import datetime, timedelta, timezone

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
)

from app.modules.agents.network.elastic_repository import (
    build_connection_query,
    normalize_connection,
)


def main() -> None:

    with ElasticsearchClient() as client:

        # Discover an actual recent connection.
        discovery_response = client.search(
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
                            }
                        ]
                    }
                },
            }
        )

        discovery_hits = discovery_response["hits"]["hits"]

        if not discovery_hits:
            print("No connection logs found.")
            return

        sample = normalize_connection(discovery_hits[0])

        source_ip = sample["source_ip"]

        event_time = datetime.fromisoformat(
            sample["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        start_time = event_time - timedelta(minutes=5)
        end_time = event_time + timedelta(seconds=1)

        query = build_connection_query(
            source_ip=source_ip,
            start_time=start_time,
            end_time=end_time,
            size=10,
        )

        print("Generated Elasticsearch Query:")
        print(json.dumps(query, indent=4))

        response = client.search(query=query)

        hits = response["hits"]["hits"]

        print("\nMatching documents:")
        print(response["hits"]["total"])

        print(f"\nReturned documents: {len(hits)}")

        print("\nNormalized Network Events:")

        for hit in hits:
            event = normalize_connection(hit)
            print(json.dumps(event, indent=4))

        if not hits:
            raise RuntimeError(
                "Expected matching connection logs"
            )

        assert all(
            normalize_connection(hit)["source_ip"] == source_ip
            for hit in hits
        )

        print("\nNetwork query and normalization test passed.")


if __name__ == "__main__":
    main()
