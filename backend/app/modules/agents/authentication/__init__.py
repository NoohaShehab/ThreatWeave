"""Authentication Agent package."""

from app.modules.agents.authentication.agent import (
    ainvestigate_authentication,
    investigate_authentication,
)

__all__ = [
    "ainvestigate_authentication",
    "investigate_authentication",
]
