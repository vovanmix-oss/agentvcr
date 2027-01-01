from __future__ import annotations

import contextlib
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import urllib.parse
import urllib.request
from email.message import Message
from typing import Any, Iterator

_IGNORED_QUERY_PARAMS = {
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "sig",
    "signature",
    "_t",
    "timestamp",
}

_IGNORED_JSON_PATHS = {
    "metadata.trace_id",
    "metadata.run_id",
    "metadata.request_id",
    "safety_identifier",
    "safetyIdentifier",
    "prompt_cache_key",
}

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "anthropic-api-key",
    "openai-api-key",
    "cookie",
    "set-cookie",
}

_SECRET_RULES = [
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+(?!<REDACTED)[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE)),
]


def sanitize_recording_slug(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ValueError("SecurityError (CVE-2026-19897 guard): invalid recording name")
    norm = raw_name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p in (".", "..") for p in parts) or re.match(r"^[A-Za-z]:", norm) or norm.startswith("//"):
        raise ValueError(f'SecurityError (CVE-2026-19897 guard): traversal rejected in "{raw_name}"')
    cleaned = [re.sub(r"[^A-Za-z0-9._-]+", "-", p).strip("-")[:120] for p in parts]
    cleaned = [c for c in cleaned if c and c not in (".", "..")]
    return "/".join(cleaned) or "recording"


class CassetteScrubber:
    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled

    def scrub_text(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        cur = text
        for name, rx in _SECRET_RULES:
            repl = "Bearer <REDACTED:BEARER_TOKEN>" if name == "BEARER_TOKEN" else f"<REDACTED:{name}>"
            cur = rx.sub(repl, cur)
        return cur

    def scrub_headers(self, headers: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in headers.items():
            lk = k.lower()
            if self.enabled and lk in _SENSITIVE_HEADERS:
                out[lk] = "<REDACTED>"
            else:
                out[lk] = self.scrub_text(str(v))
        return out


def _alpha_rename_tool_ids(node: Any) -> Any:
    id_map: dict[str, str] = {}

    def map_id(raw_id: str) -> str:
        if raw_id not in id_map:
            id_map[raw_id] = f"$TOOL_CALL_{len(id_map)}"
        return id_map[raw_id]

    def walk(val: Any) -> Any:
        if isinstance(val, list):
            return [walk(x) for x in val]
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k, v in val.items():
                if k in ("tool_call_id", "tool_use_id", "call_id") and isinstance(v, str) and v:
                    out[k] = map_id(v)
                elif (
                    k == "id"
                    and isinstance(v, str)
                    and (
                        val.get("type") in ("tool_use", "function", "function_call")
                        or v.startswith("call_")
                        or v.startswith("toolu_")
                    )
                ):
                    out[k] = map_id(v)
                else:
                    out[k] = walk(v)
            return out
        return val

    return walk(node)


def _strip_and_sort(node: Any, prefix: str = "") -> Any:
    if isinstance(node, list):
        return [_strip_and_sort(x, prefix) for x in node]
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k in sorted(node.keys()):
            full = f"{prefix}.{k}" if prefix else k
            if full in _IGNORED_JSON_PATHS or k in _IGNORED_JSON_PATHS:
                continue
            if not prefix and k == "id" and node.get("jsonrpc") == "2.0":
                continue
            if node[k] is not None:
                out[k] = _strip_and_sort(node[k], full)
        return out
    return node


def canonicalize_url(raw_url: str, scope: str = "full") -> str:
    parsed = urllib.parse.urlsplit(raw_url)
    if scope == "pathname-only":
        return parsed.path
    pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in _IGNORED_QUERY_PARAMS
    ]
    pairs.sort()
    qs = "?" + urllib.parse.urlencode(pairs) if pairs else ""
    if scope == "pathname-and-query":
        return f"{parsed.path}{qs}"
    return f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path}{qs}"


def compute_request_fingerprint(
    *,
    method: str,
    url: str,
    body_text: str = "",
    url_match_scope: str = "full",
) -> dict[str, Any]:
    norm_method = method.upper()
    canon_url = canonicalize_url(url, scope=url_match_scope)

    canon_body: Any = ""
    model: str | None = None
    is_stream = False

    if body_text.strip():
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                model = parsed.get("model") if isinstance(parsed.get("model"), str) else None
                is_stream = bool(parsed.get("stream") is True)
            canon_body = _strip_and_sort(_alpha_rename_tool_ids(parsed))
        except json.JSONDecodeError:
            canon_body = body_text

    # Must match Node `JSON.stringify({ method, url, headers, body })` byte-for-byte!
    payload_str = json.dumps(
        {
            "method": norm_method,
            "url": canon_url,
            "headers": {},
            "body": canon_body,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
    return {
        "hash": digest,
        "dialect": "openai-chat" if canon_url.endswith("/chat/completions") else "generic-http",
        "method": norm_method,
        "canonicalUrl": canon_url,
        "model": model,
        "isStreamingRequest": is_stream,
        "canonicalHeaders": {},
        "canonicalBody": canon_body,
        "canonicalBodyText": json.dumps(canon_body, separators=(",", ":"), ensure_ascii=False)
        if not isinstance(canon_body, str)
        else canon_body,
    }


class _ReplayedHttpResponse(io.BytesIO):
    """`urllib.request` response-compatible file-like object for offline replay."""

    def __init__(self, body_bytes: bytes, status: int, headers: dict[str, str], url: str) -> None:
        super().__init__(body_bytes)
        self.status = status
        self.code = status
        self.msg = 'OK'
        self.reason = 'OK'
        self.url = url
        msg = Message()
        for k, v in headers.items():
            msg[k] = v
        self.headers = msg

    def getcode(self) -> int:
        return self.status

    def info(self) -> Message:
        return self.headers

    def geturl(self) -> str:
        return self.url


class _AgentVcrUrllibHandler(urllib.request.BaseHandler):
    handler_order = 50

    def __init__(self, cassette: "AgentVcrCassette", real_opener: urllib.request.OpenerDirector) -> None:
        self.cassette = cassette
        self.real_opener = real_opener

    def http_open(self, req: urllib.request.Request) -> Any:
        return self._intercept(req)

    def https_open(self, req: urllib.request.Request) -> Any:
        return self._intercept(req)

    def _intercept(self, req: urllib.request.Request) -> Any:
        body_bytes = req.data if isinstance(req.data, bytes) else b""
        body_text = body_bytes.decode("utf-8", errors="replace")
        method = req.get_method()
        url = req.full_url
        hdrs = {k.lower(): v for k, v in req.header_items()}
        return self.cassette.execute_urllib(req, method, url, hdrs, body_text, self.real_opener)


class AgentVcrCassette:
    """Reads and writes `.agentvcr.json` v1 cassettes identically to Node `AgentVcrSession`."""

    def __init__(
        self,
        cassette_path: str,
        *,
        mode: str | None = None,
        url_match_scope: str = "full",
        scrub: bool = True,
    ) -> None:
        self.cassette_path = str(pathlib.Path(cassette_path).resolve())
        default_mode = "replay" if os.environ.get("CI") in ("true", "1") else "auto"
        self.mode = mode or os.environ.get("AGENTVCR_MODE") or default_mode
        self.url_match_scope = url_match_scope
        self.scrubber = CassetteScrubber(enabled=scrub)
        self.dirty = False
        self._consumed: set[int] = set()

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if self.mode == "record" or not os.path.exists(self.cassette_path):
            self.doc: dict[str, Any] = {
                "schemaVersion": "agentvcr/v1",
                "name": pathlib.Path(self.cassette_path).stem.replace(".agentvcr", ""),
                "createdAt": now,
                "updatedAt": now,
                "httpInteractions": [],
                "mcpExchanges": [],
            }
            if self.mode == "record":
                self.dirty = True
        else:
            with open(self.cassette_path, "r", encoding="utf-8") as f:
                self.doc = json.load(f)

    def find_match(self, fp_hash: str) -> dict[str, Any] | None:
        interactions: list[dict[str, Any]] = self.doc.get("httpInteractions", [])
        for idx, item in enumerate(interactions):
            if item.get("fingerprint", {}).get("hash") == fp_hash and idx not in self._consumed:
                self._consumed.add(idx)
                return item
        for item in interactions:
            if item.get("fingerprint", {}).get("hash") == fp_hash:
                return item
        return None

    def execute_urllib(
        self,
        req: urllib.request.Request,
        method: str,
        url: str,
        headers: dict[str, str],
        body_text: str,
        real_opener: urllib.request.OpenerDirector,
    ) -> Any:
        fp = compute_request_fingerprint(
            method=method,
            url=url,
            body_text=body_text,
            url_match_scope=self.url_match_scope,
        )
        can_replay = self.mode in ("replay", "update-missing") or (
            self.mode == "auto" and os.path.exists(self.cassette_path)
        )

        if can_replay:
            hit = self.find_match(fp["hash"])
            if hit is not None:
                resp = hit["response"]
                if hit["kind"] == "http-stream" and resp.get("chunks"):
                    joined = "".join(c["data"] for c in resp["chunks"])
                    raw = joined.encode("utf-8")
                else:
                    raw = (resp.get("bodyText") or "").encode("utf-8")
                return _ReplayedHttpResponse(raw, int(resp["status"]), resp.get("headers", {}), url)

            if self.mode == "replay" or (self.mode == "auto" and os.path.exists(self.cassette_path)):
                raise RuntimeError(
                    f"[AgentVCR Python] Strict replay miss for {method} {fp['canonicalUrl']} (hash={fp['hash'][:16]})"
                )

        with real_opener.open(req, timeout=30) as live_resp:
            raw_bytes = live_resp.read()
            status = int(getattr(live_resp, "status", 200))
            resp_hdrs = {k.lower(): v for k, v in live_resp.headers.items()}

        ct = resp_hdrs.get("content-type", "")
        decoded = self.scrubber.scrub_text(raw_bytes.decode("utf-8", errors="replace"))
        is_sse = "text/event-stream" in ct.lower()

        entry_id = f"http_{len(self.doc['httpInteractions']) + 1:03d}"
        entry: dict[str, Any] = {
            "id": entry_id,
            "kind": "http-stream" if is_sse else "http-unary",
            "recordedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "fingerprint": fp,
            "request": {
                "method": method,
                "url": url,
                "headers": self.scrubber.scrub_headers(headers),
                "bodyText": self.scrubber.scrub_text(body_text),
            },
            "response": {
                "status": status,
                "statusText": "OK",
                "headers": self.scrubber.scrub_headers(resp_hdrs),
                "latencyMs": 1.0,
                **(
                    {"chunks": [{"offsetMs": 1.0, "encoding": "utf8", "data": decoded}]}
                    if is_sse
                    else {"bodyEncoding": "utf8", "bodyText": decoded}
                ),
            },
        }
        self.doc["httpInteractions"].append(entry)
        self.dirty = True
        return _ReplayedHttpResponse(raw_bytes, status, resp_hdrs, url)

    def save(self) -> None:
        if not self.dirty:
            return
        os.makedirs(os.path.dirname(self.cassette_path), exist_ok=True)
        self.doc["updatedAt"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with open(self.cassette_path, "w", encoding="utf-8") as f:
            json.dump(self.doc, f, indent=2)
            f.write("\n")
        self.dirty = False


@contextlib.contextmanager
def use_cassette(
    cassette_path: str,
    *,
    mode: str | None = None,
    url_match_scope: str = "full",
) -> Iterator[AgentVcrCassette]:
    cas = AgentVcrCassette(cassette_path, mode=mode, url_match_scope=url_match_scope)
    real_opener = urllib.request.build_opener()
    vcr_opener = urllib.request.build_opener(_AgentVcrUrllibHandler(cas, real_opener))
    urllib.request.install_opener(vcr_opener)
    try:
        yield cas
    finally:
        urllib.request.install_opener(real_opener)
        cas.save()
