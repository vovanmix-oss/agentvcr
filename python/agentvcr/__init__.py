"""AgentVCR Python SDK — shares `.agentvcr.json` v1 cassettes directly with Node/Vitest."""

from .cassette import (
    AgentVcrCassette,
    CassetteScrubber,
    canonicalize_url,
    compute_request_fingerprint,
    detect_llm_dialect,
    sanitize_recording_slug,
    use_cassette,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "AgentVcrCassette",
    "CassetteScrubber",
    "canonicalize_url",
    "compute_request_fingerprint",
    "detect_llm_dialect",
    "sanitize_recording_slug",
    "use_cassette",
]
