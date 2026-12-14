
import copy
import json
import math
import os
import ssl
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[4]

load_dotenv(PROJECT_ROOT / ".env")


class ElasticsearchClientError(Exception):
    """Raised when an Elasticsearch request fails."""


class ElasticsearchClient:
    """Shared read-only Elasticsearch client for all agents."""

    MAX_SEARCH_ALL_PAGE_SIZE = 10_000
    MAX_SEARCH_ALL_RESULTS = 100_000
    MAX_SEARCH_ALL_PAGES = 1_000
    PIT_KEEP_ALIVE = "1m"

    def __init__(self) -> None:
        self.base_url = os.getenv(
            "ES_URL", ""
        ).strip().rstrip("/")

        self.api_key = os.getenv(
            "ES_READONLY_API_KEY", ""
        ).strip()

        self.ca_cert = os.getenv(
            "ES_CA_CERT", ""
        ).strip()

        self.default_indices = [
            index.strip()
            for index in os.getenv(
                "ES_LOGS_INDICES", ""
            ).split(",")
            if index.strip()
        ]

        # Validate required configuration
        if not self.base_url:
            raise ElasticsearchClientError(
                "ES_URL is missing"
            )

        if not self.base_url.startswith("https://"):
            raise ElasticsearchClientError(
                "ES_URL must use HTTPS"
            )

        if not self.api_key:
            raise ElasticsearchClientError(
                "ES_READONLY_API_KEY is missing"
            )

        # Configure request timeout
        try:
            self.timeout = float(
                os.getenv("ES_TIMEOUT", "60")
            )

            if not math.isfinite(self.timeout) or self.timeout <= 0:
                raise ValueError

        except ValueError as exc:
            raise ElasticsearchClientError(
                "ES_TIMEOUT must be a positive number"
            ) from exc

        # Configure TLS verification
        verify_tls_value = os.getenv(
            "ES_VERIFY_TLS", "true"
        ).strip().lower()

        if verify_tls_value not in ("true", "false"):
            raise ElasticsearchClientError(
                "ES_VERIFY_TLS must be true or false"
            )

        self.verify_tls = verify_tls_value == "true"

        # Configure authentication headers
        self.headers = {
            "Authorization": f"ApiKey {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        # Configure TLS certificate verification
        verify: bool | ssl.SSLContext

        if not self.verify_tls:
            verify = False

        elif self.ca_cert:
            try:
                ca_path = Path(self.ca_cert)

                if not ca_path.is_absolute():
                    ca_path = PROJECT_ROOT / ca_path

                verify = ssl.create_default_context(
                    cafile=str(ca_path)
                )

            except (OSError, ValueError) as exc:
                raise ElasticsearchClientError(
                    "Failed to load Elasticsearch CA certificate"
                ) from exc

        else:
            verify = True

        # Create reusable HTTP client
        self._client = httpx.Client(
            headers=self.headers,
            verify=verify,
            timeout=self.timeout,
            follow_redirects=False,
        )

    def search(
        self,
        query: dict[str, Any],
        indices: str | list[str] | None = None,
    ) -> dict[str, Any]:
        """Execute a read-only Elasticsearch search request."""

        # Use configured indices when none are provided
        if indices is None:
            indices = self.default_indices

        elif isinstance(indices, str):
            indices = [
                index.strip()
                for index in indices.split(",")
            ]

        # Validate indices
        if not indices or any(
            not isinstance(index, str)
            or not index.strip()
            or any(char in index for char in "/\\?#%,")
            or any(char.isspace() for char in index)
            or index in (".", "..")
            for index in indices
        ):
            raise ElasticsearchClientError(
                "At least one valid Elasticsearch index is required"
            )

        index_path = ",".join(indices)

        url = f"{self.base_url}/{index_path}/_search"

        # Send POST request
        try:
            response = self._client.post(
                url,
                json=query,
                params={
                    "allow_partial_search_results": "false",
                },
            )

            response.raise_for_status()

        except httpx.TimeoutException as exc:
            raise ElasticsearchClientError(
                "Elasticsearch request timed out"
            ) from exc

        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code

            if status_code == 401:
                message = "Elasticsearch authentication failed"

            elif status_code == 403:
                message = "Elasticsearch access forbidden"

            elif status_code == 404:
                message = "Elasticsearch index or endpoint not found"

            else:
                message = (
                    f"Elasticsearch returned HTTP {status_code}"
                )

            raise ElasticsearchClientError(message) from exc

        except httpx.RequestError as exc:
            raise ElasticsearchClientError(
                f"Elasticsearch request failed: {type(exc).__name__}"
            ) from exc

        # Parse JSON response
        try:
            data = response.json()

        except ValueError as exc:
            raise ElasticsearchClientError(
                "Elasticsearch returned invalid JSON"
            ) from exc

        if not isinstance(data, dict):
            raise ElasticsearchClientError(
                "Unexpected Elasticsearch response format"
            )

        if "error" in data:
            raise ElasticsearchClientError(
                "Elasticsearch returned a search error"
            )

        # Reject incomplete search results
        if data.get("timed_out") is not False:
            raise ElasticsearchClientError(
                "Elasticsearch search timed out "
                "or returned an invalid timeout status"
            )

        shards = data.get("_shards")

        if not isinstance(shards, dict):
            raise ElasticsearchClientError(
                "Missing Elasticsearch shard information"
            )

        if shards.get("failed") != 0:
            raise ElasticsearchClientError(
                "Elasticsearch search contains failed shards"
            )

        # Validate search response structure
        hits = data.get("hits")

        if not isinstance(hits, dict):
            raise ElasticsearchClientError(
                "Missing Elasticsearch hits"
            )

        if not isinstance(hits.get("hits"), list):
            raise ElasticsearchClientError(
                "Invalid Elasticsearch hits format"
            )

        return data

    def search_all(
        self,
        query: dict[str, Any],
        indices: str | list[str] | None = None,
        *,
        page_size: int = 1_000,
        max_results: int = MAX_SEARCH_ALL_RESULTS,
        max_pages: int = MAX_SEARCH_ALL_PAGES,
    ) -> dict[str, Any]:
        """Return every matching hit using a PIT and search_after."""

        if not isinstance(query, dict):
            raise ElasticsearchClientError(
                "Elasticsearch query must be an object"
            )

        if (
            isinstance(page_size, bool)
            or not isinstance(page_size, int)
            or not 1 <= page_size <= self.MAX_SEARCH_ALL_PAGE_SIZE
        ):
            raise ElasticsearchClientError(
                "page_size must be between 1 and "
                f"{self.MAX_SEARCH_ALL_PAGE_SIZE}"
            )

        if (
            isinstance(max_results, bool)
            or not isinstance(max_results, int)
            or not 1 <= max_results <= self.MAX_SEARCH_ALL_RESULTS
        ):
            raise ElasticsearchClientError(
                "max_results must be between 1 and "
                f"{self.MAX_SEARCH_ALL_RESULTS}"
            )

        if (
            isinstance(max_pages, bool)
            or not isinstance(max_pages, int)
            or not 1 <= max_pages <= self.MAX_SEARCH_ALL_PAGES
        ):
            raise ElasticsearchClientError(
                "max_pages must be between 1 and "
                f"{self.MAX_SEARCH_ALL_PAGES}"
            )

        if indices is None:
            selected_indices = self.default_indices
        elif isinstance(indices, str):
            selected_indices = [
                index.strip() for index in indices.split(",")
            ]
        else:
            selected_indices = indices

        if not selected_indices or any(
            not isinstance(index, str)
            or not index.strip()
            or any(char in index for char in "/\\?#%,")
            or any(char.isspace() for char in index)
            or index in (".", "..")
            for index in selected_indices
        ):
            raise ElasticsearchClientError(
                "At least one valid Elasticsearch index is required"
            )

        if "pit" in query or "search_after" in query:
            raise ElasticsearchClientError(
                "search_all manages PIT and search_after internally"
            )

        query_from = query.get("from", 0)
        if (
            isinstance(query_from, bool)
            or not isinstance(query_from, int)
            or query_from != 0
        ):
            raise ElasticsearchClientError(
                "search_all does not support a non-zero from value"
            )

        request_template = copy.deepcopy(query)
        request_template.pop("from", None)
        request_template["size"] = page_size
        request_template["track_total_hits"] = True

        sort = request_template.get("sort")
        if sort is None:
            sort_fields: list[Any] = []
        elif isinstance(sort, list):
            sort_fields = sort
        elif isinstance(sort, (str, dict)):
            sort_fields = [sort]
        else:
            raise ElasticsearchClientError(
                "Elasticsearch sort must be a string, object, or list"
            )

        shard_doc_positions = []
        for position, field in enumerate(sort_fields):
            if isinstance(field, str) and field == "_shard_doc":
                shard_doc_positions.append(position)
            elif isinstance(field, dict) and "_shard_doc" in field:
                shard_doc_positions.append(position)

        if shard_doc_positions:
            if (
                len(shard_doc_positions) != 1
                or shard_doc_positions[0] != len(sort_fields) - 1
            ):
                raise ElasticsearchClientError(
                    "_shard_doc must appear once as the final sort field"
                )
        else:
            sort_fields.append({"_shard_doc": "asc"})

        request_template["sort"] = sort_fields

        pit_url = (
            f"{self.base_url}/"
            f"{','.join(selected_indices)}/_pit"
        )
        pit_id = None

        try:
            pit_response = self._request_json(
                "POST",
                pit_url,
                params={
                    "keep_alive": self.PIT_KEEP_ALIVE,
                    "allow_partial_search_results": "false",
                },
            )
            pit_id = pit_response.get("id")
            if not isinstance(pit_id, str) or not pit_id:
                raise ElasticsearchClientError(
                    "Elasticsearch returned an invalid PIT ID"
                )

            self._validate_shards(pit_response)

            search_url = f"{self.base_url}/_search"
            hits = []
            seen_cursors = set()
            seen_documents = set()
            search_after = None
            expected_total = None
            page_count = 0
            elapsed_ms = 0
            last_response = None

            while True:
                if page_count >= max_pages:
                    raise ElasticsearchClientError(
                        "Elasticsearch pagination exceeded max_pages"
                    )

                page_query = copy.deepcopy(request_template)
                page_query["pit"] = {
                    "id": pit_id,
                    "keep_alive": self.PIT_KEEP_ALIVE,
                }
                if search_after is not None:
                    page_query["search_after"] = search_after

                response = self._request_json(
                    "POST",
                    search_url,
                    json_body=page_query,
                    params={
                        "allow_partial_search_results": "false",
                    },
                )

                latest_pit_id = response.get("pit_id")
                if latest_pit_id is not None:
                    if not isinstance(latest_pit_id, str) or not latest_pit_id:
                        raise ElasticsearchClientError(
                            "Elasticsearch returned an invalid PIT ID"
                        )
                    pit_id = latest_pit_id

                self._validate_search_response(response)

                response_hits = response["hits"]["hits"]
                total = response["hits"].get("total")
                if (
                    not isinstance(total, dict)
                    or total.get("relation") != "eq"
                    or isinstance(total.get("value"), bool)
                    or not isinstance(total.get("value"), int)
                    or total["value"] < 0
                ):
                    raise ElasticsearchClientError(
                        "Elasticsearch did not return an exact total hit count"
                    )

                if expected_total is None:
                    expected_total = total["value"]
                    if expected_total > max_results:
                        raise ElasticsearchClientError(
                            "Elasticsearch results exceed max_results"
                        )
                elif total["value"] != expected_total:
                    raise ElasticsearchClientError(
                        "Elasticsearch PIT total changed between pages"
                    )

                if len(response_hits) > page_size:
                    raise ElasticsearchClientError(
                        "Elasticsearch returned more hits than requested"
                    )
                if len(hits) + len(response_hits) > expected_total:
                    raise ElasticsearchClientError(
                        "Elasticsearch returned more hits than its exact total"
                    )
                if not response_hits and len(hits) < expected_total:
                    raise ElasticsearchClientError(
                        "Elasticsearch pagination ended before all hits were returned"
                    )

                page_cursors = []
                for hit in response_hits:
                    if not isinstance(hit, dict):
                        raise ElasticsearchClientError(
                            "Elasticsearch returned an invalid hit"
                        )

                    sort_values = hit.get("sort")
                    if not isinstance(sort_values, list) or not sort_values:
                        raise ElasticsearchClientError(
                            "Elasticsearch hit is missing its pagination cursor"
                        )
                    if (
                        len(sort_values) != len(sort_fields)
                        or any(
                            value is not None
                            and not isinstance(
                                value,
                                (str, int, float, bool),
                            )
                            for value in sort_values
                        )
                    ):
                        raise ElasticsearchClientError(
                            "Elasticsearch hit has an invalid pagination cursor"
                        )

                    try:
                        cursor_key = json.dumps(
                            sort_values,
                            sort_keys=True,
                            separators=(",", ":"),
                            allow_nan=False,
                        )
                    except (TypeError, ValueError) as exc:
                        raise ElasticsearchClientError(
                            "Elasticsearch returned an invalid pagination cursor"
                        ) from exc

                    if cursor_key in seen_cursors:
                        raise ElasticsearchClientError(
                            "Elasticsearch repeated a pagination cursor"
                        )
                    seen_cursors.add(cursor_key)
                    page_cursors.append(sort_values)

                    index = hit.get("_index")
                    document_id = hit.get("_id")
                    if isinstance(index, str) and isinstance(document_id, str):
                        document_key = (index, document_id)
                        if document_key in seen_documents:
                            raise ElasticsearchClientError(
                                "Elasticsearch returned a duplicate document"
                            )
                        seen_documents.add(document_key)

                if len(hits) + len(response_hits) > max_results:
                    raise ElasticsearchClientError(
                        "Elasticsearch results exceed max_results"
                    )

                hits.extend(response_hits)
                page_count += 1
                last_response = response
                took = response.get("took")
                if isinstance(took, int) and not isinstance(took, bool):
                    elapsed_ms += took

                if len(hits) == expected_total:
                    break

                if len(response_hits) != page_size:
                    raise ElasticsearchClientError(
                        "Elasticsearch pagination terminated unexpectedly"
                    )

                if not page_cursors:
                    raise ElasticsearchClientError(
                        "Elasticsearch pagination returned no cursor"
                    )
                search_after = page_cursors[-1]

            if last_response is None or expected_total is None:
                raise ElasticsearchClientError(
                    "Elasticsearch pagination returned no response"
                )

            result = dict(last_response)
            result_hits = dict(last_response["hits"])
            result_hits["hits"] = hits
            result_hits["total"] = {
                "value": expected_total,
                "relation": "eq",
            }
            result["hits"] = result_hits
            result["took"] = elapsed_ms
            result.pop("pit_id", None)
            return result
        finally:
            if pit_id is not None:
                self._close_point_in_time(pit_id)

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        try:
            response = self._client.request(
                method,
                url,
                json=json_body,
                params=params,
            )
            response.raise_for_status()

        except httpx.TimeoutException as exc:
            raise ElasticsearchClientError(
                "Elasticsearch request timed out"
            ) from exc

        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code
            if status_code == 401:
                message = "Elasticsearch authentication failed"
            elif status_code == 403:
                message = "Elasticsearch access forbidden"
            elif status_code == 404:
                message = "Elasticsearch index or endpoint not found"
            else:
                message = f"Elasticsearch returned HTTP {status_code}"
            raise ElasticsearchClientError(message) from exc

        except httpx.RequestError as exc:
            raise ElasticsearchClientError(
                f"Elasticsearch request failed: {type(exc).__name__}"
            ) from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise ElasticsearchClientError(
                "Elasticsearch returned invalid JSON"
            ) from exc

        if not isinstance(data, dict):
            raise ElasticsearchClientError(
                "Unexpected Elasticsearch response format"
            )
        if "error" in data:
            raise ElasticsearchClientError(
                "Elasticsearch returned a search error"
            )

        return data

    @staticmethod
    def _validate_shards(response: dict[str, Any]) -> None:
        shards = response.get("_shards")
        if not isinstance(shards, dict):
            raise ElasticsearchClientError(
                "Missing Elasticsearch shard information"
            )
        if shards.get("failed") != 0:
            raise ElasticsearchClientError(
                "Elasticsearch search contains failed shards"
            )

    @classmethod
    def _validate_search_response(
        cls,
        response: dict[str, Any],
    ) -> None:
        if response.get("timed_out") is not False:
            raise ElasticsearchClientError(
                "Elasticsearch search timed out "
                "or returned an invalid timeout status"
            )
        cls._validate_shards(response)

        hits = response.get("hits")
        if not isinstance(hits, dict):
            raise ElasticsearchClientError(
                "Missing Elasticsearch hits"
            )
        if not isinstance(hits.get("hits"), list):
            raise ElasticsearchClientError(
                "Invalid Elasticsearch hits format"
            )

    def _close_point_in_time(self, pit_id: str) -> None:
        response = self._request_json(
            "DELETE",
            f"{self.base_url}/_pit",
            json_body={"id": pit_id},
        )
        if response.get("succeeded") is not True:
            raise ElasticsearchClientError(
                "Elasticsearch did not confirm PIT closure"
            )

    def close(self) -> None:
        """Close the HTTP client and release resources."""
        self._client.close()

    def __enter__(self) -> "ElasticsearchClient":
        return self

    def __exit__(
        self,
        exc_type: Any,
        exc_value: Any,
        traceback: Any,
    ) -> None:
        self.close()
