
from datetime import datetime, timedelta, timezone

from app.schemas.alerts import AlertSchema, Source, Target

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
)

from app.modules.agents.network.agent import (
    investigate_network,
)

from app.modules.agents.network.elastic_repository import (
    ElasticNetworkRepository,
    normalize_connection,
)


def main():

    with ElasticsearchClient() as client:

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
                                    "log_source.keyword": "zeek"
                                }
                            },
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
                        ]
                    }
                },
            }
        )

        hits = response["hits"]["hits"]

        if not hits:
            raise RuntimeError("No real connection logs found")

        sample = normalize_connection(hits[0])

        event_time = datetime.fromisoformat(
            sample["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        repository = ElasticNetworkRepository(
            client=client
        )

        alert = AlertSchema(
            alert_id="ALT-REAL-NORMAL-001",
            rule_id="RULE-NORMAL",
            rule_type="network",
            alert_type="normal_traffic",
            severity="low",
            timestamp=event_time + timedelta(seconds=1),
            source=Source(ip=sample["source_ip"]),
            target=Target(ip=sample["destination_ip"]),
        )

        print("\n=== REAL NETWORK ALERT ===")
        print(alert.model_dump_json(indent=2))

        result = investigate_network(
            alert=alert,
            repository=repository,
        )

        print("\n=== REAL NETWORK INVESTIGATION RESULT ===")
        print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
