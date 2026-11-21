
class NetworkInvestigationError(Exception):
    """Base error for network investigations."""


class NetworkEvidenceError(
    NetworkInvestigationError,
    ValueError,
):
    """Required network evidence is missing or invalid."""


class NetworkToolLimitError(
    NetworkInvestigationError,
    RuntimeError,
):
    """Investigation exceeded the allowed tool rounds."""


class NetworkLLMError(NetworkInvestigationError):
    """The language model failed during investigation."""


class NetworkRepositoryError(
    NetworkInvestigationError,
    RuntimeError,
):
    """The network repository could not safely provide evidence."""


class NetworkToolArgumentError(
    NetworkInvestigationError,
    ValueError,
):
    """An LLM generated invalid arguments for a network tool."""


class NetworkToolExecutionError(
    NetworkInvestigationError,
    RuntimeError,
):
    """A network tool could not be executed safely."""
