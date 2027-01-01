"""AgentVCR Python SDK — shares `.agentvcr.json` v1 cassettes directly with Node/Vitest."""

from .cassette import (
    AgentVcrCassette,
    CassetteScrubber,
    compute_request_fingerprint,
    sanitize_recording_slug,
    use_cassette,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AgentVcrCassette",
    "CassetteScrubber",
    "compute_request_fingerprint",
    "sanitize_recording_slug",
    "use_cassette",
]
