
from typing import Any

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)


TEST_CASES: list[dict[str, Any]] = [

    # 1. Basic search
    {
        "name": "Basic Search - match_all",
        "query": {
            "size": 1,
            "track_total_hits": False,
            "query": {
                "match_all": {}
            },
        },
    },

    # 2. Exact value matching
    {
        "name": "Network Connections - term",
        "query": {
            "size": 5,
            "query": {
                "term": {
                    "event.dataset.keyword": "zeek.connection"
                }
            },
        },
    },

    # 3. Multiple values
    {
        "name": "Multiple Hosts - terms",
        "query": {
            "size": 5,
            "query": {
                "terms": {
                    "host.name": [
                        "fs-srv-01",
                        "web-server",
                    ]
                }
            },
        },
    },

    # 4. Multiple mandatory filters
    {
        "name": "Network Investigation - bool filter",
        "query": {
            "size": 5,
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
                            "range": {
                                "@timestamp": {
                                    "gte": "now-1h"
                                }
                            }
                        },
                    ]
                }
            },
        },
    },

    # 5. Exclude unwanted traffic
    {
        "name": "Exclude DHCP Traffic - must_not",
        "query": {
            "size": 5,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "term": {
                                "event.dataset.keyword":
                                    "zeek.connection"
                            }
                        }
                    ],
                    "must_not": [
                        {
                            "match": {
                                "network.protocol": "dhcp"
                            }
                        }
                    ],
                }
            },
        },
    },

    # 6. OR conditions
    {
        "name": "Destination Ports - should",
        "query": {
            "size": 5,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "term": {
                                "event.dataset.keyword":
                                    "zeek.connection"
                            }
                        }
                    ],
                    "should": [
                        {
                            "term": {
                                "destination.port": 22
                            }
                        },
                        {
                            "term": {
                                "destination.port": 80
                            }
                        },
                        {
                            "term": {
                                "destination.port": 443
                            }
                        },
                    ],
                    "minimum_should_match": 1,
                }
            },
        },
    },

    # 7. Time range
    {
        "name": "Time Range - Last Hour",
        "query": {
            "size": 5,
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": "now-1h",
                        "lte": "now",
                    }
                }
            },
        },
    },

    # 8. Web phrase search
    {
        "name": "Web Logs - match_phrase",
        "query": {
            "size": 5,
            "query": {
                "match_phrase": {
                    "url.original": "/vulnerabilities/sqli"
                }
            },
        },
    },

    # 9. Wildcard search
    {
        "name": "URL Pattern - wildcard",
        "query": {
            "size": 5,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": "now-24h"
                                }
                            }
                        },
                        {
                            "wildcard": {
                                "url.original.keyword":
                                    "*vulnerabilities*"
                            }
                        },
                    ]
                }
            },
        },
    },

    # 10. Field existence
    {
        "name": "ModSecurity Logs - exists",
        "query": {
            "size": 5,
            "query": {
                "exists": {
                    "field": "modsecurity.transaction_id"
                }
            },
        },
    },

    # 11. OS Agent query
    {
        "name": "OS Agent - Sysmon and Auditd",
        "query": {
            "size": 5,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "terms": {
                                "log_source.keyword": [
                                    "sysmon",
                                    "auditd",
                                ]
                            }
                        },
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": "now-1h"
                                }
                            }
                        },
                    ]
                }
            },
        },
    },

    # 12. DNS logs
    {
        "name": "Network DNS Logs",
        "query": {
            "size": 5,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "term": {
                                "event.dataset.keyword":
                                    "zeek.dns"
                            }
                        },
                        {
                            "exists": {
                                "field": "dns.question.name"
                            }
                        },
                    ]
                }
            },
        },
    },

    # 13. TLS logs
    {
        "name": "Network TLS Logs",
        "query": {
            "size": 5,
            "query": {
                "term": {
                    "event.dataset.keyword": "zeek.ssl"
                }
            },
        },
    },

    # 14. Numeric range
    {
        "name": "Network Traffic - Numeric Range",
        "query": {
            "size": 5,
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
                            "range": {
                                "source.bytes": {
                                    "gte": 1000
                                }
                            }
                        },
                    ]
                }
            },
        },
    },

    # 15. Source field selection
    {
        "name": "Selected Fields - _source",
        "query": {
            "size": 5,
            "_source": [
                "@timestamp",
                "source.ip",
                "destination.ip",
                "destination.port",
                "network.transport",
                "event.dataset",
            ],
            "query": {
                "term": {
                    "event.dataset.keyword": "zeek.connection"
                }
            },
        },
    },

    # 16. Sorting
    {
        "name": "Latest Logs - sort",
        "query": {
            "size": 5,
            "sort": [
                {
                    "@timestamp": "desc"
                }
            ],
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": "now-1h"
                    }
                }
            },
        },
    },

    # 17. Aggregations
    {
        "name": "Log Sources - Aggregations",
        "expected_aggregation": "log_sources",
        "query": {
            "size": 0,
            "track_total_hits": False,
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": "now-1h"
                    }
                }
            },
            "aggs": {
                "log_sources": {
                    "terms": {
                        "field": "log_source.keyword",
                        "size": 20,
                    }
                }
            },
        },
    },

    # 18. Custom index
    {
        "name": "Custom Webserver Index",
        "indices": [
            "logs-webserver-default"
        ],
        "query": {
            "size": 5,
            "query": {
                "match_all": {}
            },
        },
    },

    # 19. Original Web Agent query
    {
        "name": "Original Web Agent Query",
        "query": {
            "size": 20,
            "sort": [
                {
                    "@timestamp": "desc"
                }
            ],
            "query": {
                "bool": {
                    "filter": [
                        {
                            "term": {
                                "host.name": "web-server"
                            }
                        },
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": "now-24h"
                                }
                            }
                        },
                    ],
                    "should": [
                        {
                            "match_phrase": {
                                "url.original":
                                    "/vulnerabilities/sqli"
                            }
                        },
                        {
                            "match_phrase": {
                                "url.original":
                                    "/vulnerabilities/xss"
                            }
                        },
                        {
                            "match_phrase": {
                                "url.original": "script"
                            }
                        },
                        {
                            "match_phrase": {
                                "http.request.body.content":
                                    "script"
                            }
                        },
                        {
                            "match_phrase": {
                                "http.request.body.content":
                                    "union select"
                            }
                        },
                    ],
                    "minimum_should_match": 1,
                }
            },
        },
    },

    # 20. Expected empty results
    {
        "name": "Empty Results",
        "expect_empty": True,
        "query": {
            "size": 5,
            "query": {
                "match_none": {}
            },
        },
    },
]


def run_test(
    client: ElasticsearchClient,
    test_case: dict[str, Any],
) -> str:
    """Run one real Elasticsearch search test."""

    name = test_case["name"]

    print(f"\nRunning: {name}")

    try:
        response = client.search(
            query=test_case["query"],
            indices=test_case.get("indices"),
        )

        hits = response["hits"]["hits"]
        took = response.get("took", "unknown")

        expected_aggregation = test_case.get(
            "expected_aggregation"
        )

        if expected_aggregation:
            aggregations = response.get("aggregations", {})
            result = aggregations.get(expected_aggregation)

            if (
                not isinstance(result, dict)
                or not isinstance(result.get("buckets"), list)
            ):
                raise ValueError(
                    "Expected aggregation is missing or invalid"
                )

            buckets = result["buckets"]

            print(f"[PASS] {name}")
            print(f"Execution time: {took} ms")
            print(f"Aggregation buckets: {len(buckets)}")

            for bucket in buckets:
                print(
                    f"  {bucket['key']}: "
                    f"{bucket['doc_count']} logs"
                )

            return "passed" if buckets else "empty"

        if test_case.get("expect_empty"):
            if hits:
                raise ValueError(
                    "Expected empty search results"
                )

            print(f"[PASS] {name}")
            print("Empty results handled correctly.")

            return "passed"

        if not hits:
            print(f"[EMPTY] {name}")
            print("Request successful, but no matching logs.")
            print(f"Execution time: {took} ms")

            return "empty"

        print(f"[PASS] {name}")
        print(f"Execution time: {took} ms")
        print(f"Returned logs: {len(hits)}")

        return "passed"

    except (ElasticsearchClientError, ValueError) as exc:
        print(f"[FAIL] {name}")
        print(f"Error: {exc}")

        return "failed"


def main() -> None:
    results = {
        "passed": 0,
        "empty": 0,
        "failed": 0,
    }

    print("=" * 65)
    print("THREATWEAVE - ELASTICSEARCH CLIENT TEST SUITE")
    print("=" * 65)

    try:
        with ElasticsearchClient() as client:

            for test_case in TEST_CASES:
                result = run_test(client, test_case)
                results[result] += 1

    except ElasticsearchClientError as exc:
        print(f"Client initialization failed: {exc}")
        raise SystemExit(1)

    print("\n" + "=" * 65)
    print("TEST SUMMARY")
    print("=" * 65)

    print(f"Total tests:       {len(TEST_CASES)}")
    print(f"Passed:            {results['passed']}")
    print(f"No matching logs:  {results['empty']}")
    print(f"Failed:            {results['failed']}")

    if results["failed"]:
        print("\nSome requests failed.")
        raise SystemExit(1)

    print("\nAll Elasticsearch requests completed successfully.")

    if results["empty"]:
        print(
            "Some queries returned no matching data. "
            "Review their filters and field mappings."
        )


if __name__ == "__main__":
    main()
