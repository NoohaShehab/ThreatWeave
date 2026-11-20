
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
