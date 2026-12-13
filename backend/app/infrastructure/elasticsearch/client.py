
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
