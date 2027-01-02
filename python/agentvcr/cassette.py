from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import http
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
    "x-auth-token",
    "x-access-token",
}

_SENSITIVE_QUERY_PARAMS = {
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "auth",
    "signature",
    "sig",
    "x-amz-signature",
    "client_secret",
}

_UNAMBIGUOUS_JSON_SECRET_KEYS = _SENSITIVE_HEADERS | {
    "api_key",
    "apikey",
    "access_token",
    "x-amz-signature",
    "client_secret",
}

_PEM_KEY_TYPES = ("RSA ", "EC ", "OPENSSH ", "DSA ", "ENCRYPTED ", "")

_SECRET_RULES = [
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{16,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+(?!<REDACTED)[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE)),
]


def _scrub_pem_blocks_linear(text: str) -> str:
    """Linear O(N) PEM private-key scrubber matching Node replaceOrFindPemBlocks."""
    cursor = 0
    out: list[str] = []
    begin_prefix = "-----BEGIN "
    private_suffix = "PRIVATE KEY-----"
    n = len(text)

    while cursor < n:
        b_idx = text.find(begin_prefix, cursor)
        if b_idx == -1:
            out.append(text[cursor:])
            break
        out.append(text[cursor:b_idx])

        matched_type: str | None = None
        for kt in _PEM_KEY_TYPES:
            header = f"{begin_prefix}{kt}{private_suffix}"
            if text.startswith(header, b_idx):
                matched_type = kt
                break

        if matched_type is None:
            out.append(begin_prefix)
            cursor = b_idx + len(begin_prefix)
            continue

        header_len = len(f"{begin_prefix}{matched_type}{private_suffix}")
        footer = f"-----END {matched_type}{private_suffix}"
        next_begin = text.find(begin_prefix, b_idx + header_len)
        f_idx = text.find(footer, b_idx + header_len)

        if f_idx == -1:
            out.append(text[b_idx:])
            break

        if next_begin != -1 and next_begin < f_idx:
            out.append(text[b_idx:next_begin])
            cursor = next_begin
            continue

        out.append("<REDACTED:PEM_PRIVATE_KEY>")
        cursor = f_idx + len(footer)

    return "".join(out)


def sanitize_recording_slug(raw_name: str) -> str:
    if not raw_name or not isinstance(raw_name, str) or "\x00" in raw_name:
        raise ValueError("SecurityError (CVE-2026-19897 guard): invalid recording name")
    norm = raw_name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p in (".", "..") for p in parts) or re.match(r"^[A-Za-z]:", norm) or norm.startswith("//"):
        raise ValueError(f'SecurityError (CVE-2026-19897 guard): traversal rejected in "{raw_name}"')
    cleaned = [re.sub(r"[^A-Za-z0-9._-]+", "-", p).strip("-")[:120] for p in parts]
    cleaned = [c for c in cleaned if c and c not in (".", "..")]
    return "/".join(cleaned) or "recording"


class CassetteScrubber:
    def __init__(
        self,
        *,
        enabled: bool = True,
        redact_headers: list[str] | None = None,
        redact_query_params: list[str] | None = None,
        custom_secret_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    ) -> None:
        self.enabled = enabled
        extra_h = {h.lower() for h in (redact_headers or [])}
        extra_q = {q.lower() for q in (redact_query_params or [])}
        self._sensitive_headers = _SENSITIVE_HEADERS | extra_h
        self._sensitive_query_params = _SENSITIVE_QUERY_PARAMS | extra_q
        self._json_secret_keys = _UNAMBIGUOUS_JSON_SECRET_KEYS | extra_h | extra_q
        self._rules = list(_SECRET_RULES) + list(custom_secret_patterns or [])

    def scrub_text(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        cur = _scrub_pem_blocks_linear(text)
        for name, rx in self._rules:
            repl = "Bearer <REDACTED:BEARER_TOKEN>" if name == "BEARER_TOKEN" else f"<REDACTED:{name}>"
            cur = rx.sub(repl, cur)
        return cur

    def scrub_url(self, raw_url: str) -> str:
        if not self.enabled or not raw_url:
            return raw_url
        try:
            parsed = urllib.parse.urlsplit(raw_url)
            if not parsed.scheme:
                return self.scrub_text(raw_url)
            pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            mutated = False
            new_pairs: list[tuple[str, str]] = []
            for k, v in pairs:
                if k.lower() in self._sensitive_query_params:
                    new_pairs.append((k, "<REDACTED>"))
                    mutated = True
                else:
                    new_pairs.append((k, v))
            if not mutated:
                return self.scrub_text(raw_url)
            new_query = urllib.parse.urlencode(new_pairs)
            rebuilt = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))
            return self.scrub_text(rebuilt)
        except Exception:
            return self.scrub_text(raw_url)

    def scrub_headers(self, headers: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in headers.items():
            lk = k.lower()
            if self.enabled and lk in self._sensitive_headers:
                out[lk] = "<REDACTED>"
            else:
                out[lk] = self.scrub_text(str(v))
        return out

    def scrub_json_value(self, val: Any) -> Any:
        if not self.enabled or val is None:
            return val
        if isinstance(val, str):
            return self.scrub_text(val)
        if isinstance(val, list):
            return [self.scrub_json_value(item) for item in val]
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k, v in val.items():
                if isinstance(v, str) and k.lower() in self._json_secret_keys:
                    out[k] = "<REDACTED>"
                else:
                    out[k] = self.scrub_json_value(v)
            return out
        return val


def _encode_uri_component(val: str) -> str:
    """Matches ECMAScript encodeURIComponent byte-for-byte (safe: -_.!~*'())."""
    return urllib.parse.quote(val, safe="-_.!~*'()")


def _utf16_sort_key(s: str) -> tuple[int, ...]:
    """Matches JavaScript UTF-16 code-unit lexicographical comparison (< / >)."""
    raw = s.encode("utf-16-le")
    return tuple(int.from_bytes(raw[i : i + 2], "little") for i in range(0, len(raw), 2))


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


def _normalize_js_number(val: Any) -> Any:
    if isinstance(val, bool):
        return val
    if isinstance(val, float):
        if val == 0.0:
            return 0
        if val.is_integer() and abs(val) < 9007199254740992:
            return int(val)
    return val


def _strip_and_sort(node: Any, prefix: str = "", ignored_paths: set[str] | None = None) -> Any:
    ignored = ignored_paths if ignored_paths is not None else _IGNORED_JSON_PATHS
    if isinstance(node, list):
        return [_strip_and_sort(x, prefix, ignored) for x in node]
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k in sorted(node.keys(), key=_utf16_sort_key):
            full = f"{prefix}.{k}" if prefix else k
            if full in ignored or f"*.{k}" in ignored:
                continue
            if not prefix and k == "id" and node.get("jsonrpc") == "2.0":
                continue
            # Preserve JSON `null` (`None`) identically to Node `JSON.stringify`!
            out[k] = _strip_and_sort(node[k], full, ignored)
        return out
    return _normalize_js_number(node)


def detect_llm_dialect(url_str: str, parsed_body: Any = None) -> str:
    parsed = urllib.parse.urlsplit(url_str)
    lower = (parsed.path or url_str).lower()
    if lower.endswith("/chat/completions"):
        return "openai-chat"
    if lower.endswith("/responses"):
        return "openai-responses"
    if lower.endswith("/embeddings"):
        return "openai-embeddings"
    if lower.endswith("/v1/messages") or lower.endswith("/messages"):
        if isinstance(parsed_body, dict) and "max_tokens" in parsed_body:
            return "anthropic-messages"
    if ":generatecontent" in lower or ":streamgeneratecontent" in lower:
        return "gemini-generate"
    if isinstance(parsed_body, dict) and parsed_body.get("jsonrpc") == "2.0":
        return "mcp-jsonrpc"
    return "generic-http"


def canonicalize_url(
    raw_url: str,
    scope: str = "full",
    ignore_query_params: set[str] | None = None,
) -> str:
    trimmed = raw_url.strip()
    ignored = _IGNORED_QUERY_PARAMS | {p.lower() for p in (ignore_query_params or set())}
    is_relative = trimmed.startswith("/")
    parsed = urllib.parse.urlsplit(f"http://agentvcr.local{trimmed}" if is_relative else trimmed)
    if not parsed.scheme and not is_relative:
        if scope == "pathname-only":
            return trimmed.split("?", 1)[0]
        return trimmed

    path = parsed.path or "/"
    if scope == "pathname-only":
        return path

    pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in ignored
    ]
    pairs.sort(key=lambda kv: (_utf16_sort_key(kv[0]), _utf16_sort_key(kv[1])))
    qs = (
        "?" + "&".join(f"{_encode_uri_component(k)}={_encode_uri_component(v)}" for k, v in pairs)
        if pairs
        else ""
    )
    if scope == "pathname-and-query" or is_relative:
        return f"{path}{qs}"

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    return f"{scheme}://{netloc}{path}{qs}"


def compute_request_fingerprint(
    *,
    method: str,
    url: str,
    body_text: str = "",
    url_match_scope: str = "full",
    ignore_json_paths: set[str] | None = None,
    ignore_query_params: set[str] | None = None,
) -> dict[str, Any]:
    norm_method = method.upper()
    canon_url = canonicalize_url(url, scope=url_match_scope, ignore_query_params=ignore_query_params)

    canon_body: Any = ""
    parsed_json: Any = None
    is_json = False
    model: str | None = None
    is_stream = False

    if body_text.strip():
        try:
            parsed_json = json.loads(body_text)
            is_json = True
            if isinstance(parsed_json, dict):
                model = parsed_json.get("model") if isinstance(parsed_json.get("model"), str) else None
                is_stream = bool(parsed_json.get("stream") is True)
            merged_ignored = _IGNORED_JSON_PATHS | set(ignore_json_paths or set())
            canon_body = _strip_and_sort(_alpha_rename_tool_ids(parsed_json), "", merged_ignored)
        except json.JSONDecodeError:
            canon_body = body_text

    dialect = detect_llm_dialect(url, parsed_json if is_json else None)
    if dialect == "gemini-generate":
        m = re.search(r"/models/([^/:?]+):(stream)?generateContent", url, re.IGNORECASE)
        if m:
            if m.group(1) and not model:
                model = m.group(1)
            if m.group(2):
                is_stream = True
        if "alt=sse" in url.lower():
            is_stream = True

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
        "dialect": dialect,
        "method": norm_method,
        "canonicalUrl": canon_url,
        "model": model,
        "isStreamingRequest": is_stream,
        "canonicalHeaders": {},
        "canonicalBody": canon_body,
        "canonicalBodyText": (
            json.dumps(canon_body, separators=(",", ":"), ensure_ascii=False)
            if not isinstance(canon_body, str)
            else canon_body
        ),
    }


def _resolve_status_phrase(status: int, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    try:
        return http.HTTPStatus(status).phrase
    except ValueError:
        return "OK"


class _ReplayedHttpResponse(io.BytesIO):
    """`urllib.request` response-compatible file-like object for offline replay."""

    def __init__(
        self,
        body_bytes: bytes,
        status: int,
        headers: dict[str, str],
        url: str,
        status_text: str | None = None,
    ) -> None:
        super().__init__(body_bytes)
        phrase = _resolve_status_phrase(status, status_text)
        self.status = status
        self.code = status
        self.msg = phrase
        self.reason = phrase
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


def _is_binary_content_type(ct: str) -> bool:
    lower = ct.lower()
    return any(
        tok in lower
        for tok in (
            "octet-stream",
            "image/",
            "audio/",
            "video/",
            "protobuf",
            "application/pdf",
            "application/zip",
        )
    )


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
            if self.doc.get("schemaVersion") != "agentvcr/v1":
                raise ValueError(f"Unsupported AgentVCR schemaVersion in {self.cassette_path}")

    def _item_matches(self, idx: int, item: dict[str, Any], fp_hash: str) -> bool:
        if item.get("fingerprint", {}).get("hash") == fp_hash:
            return True
        if self.url_match_scope == "full":
            return False
        req = item.get("request", {})
        recomputed = compute_request_fingerprint(
            method=str(req.get("method", "GET")),
            url=str(req.get("url", "http://localhost/")),
            body_text=str(req.get("bodyText", "")),
            url_match_scope=self.url_match_scope,
        )["hash"]
        return recomputed == fp_hash

    def find_match(self, fp_hash: str) -> dict[str, Any] | None:
        interactions: list[dict[str, Any]] = self.doc.get("httpInteractions", [])
        for idx, item in enumerate(interactions):
            if idx not in self._consumed and self._item_matches(idx, item, fp_hash):
                self._consumed.add(idx)
                return item
        for idx, item in enumerate(interactions):
            if self._item_matches(idx, item, fp_hash):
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
        if self.mode == "passthrough":
            return real_opener.open(req, timeout=30)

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
                    parts: list[bytes] = []
                    for c in resp["chunks"]:
                        if c.get("encoding") == "base64":
                            parts.append(base64.b64decode(c.get("data") or ""))
                        else:
                            parts.append((c.get("data") or "").encode("utf-8"))
                    raw = b"".join(parts)
                elif resp.get("bodyEncoding") == "base64":
                    raw = base64.b64decode(resp.get("bodyText") or "")
                else:
                    raw = (resp.get("bodyText") or "").encode("utf-8")
                return _ReplayedHttpResponse(
                    raw,
                    int(resp["status"]),
                    resp.get("headers", {}),
                    url,
                    status_text=resp.get("statusText"),
                )

            if self.mode == "replay" or (self.mode == "auto" and os.path.exists(self.cassette_path)):
                raise RuntimeError(
                    f"[AgentVCR Python] Strict replay miss for {method} {fp['canonicalUrl']} (hash={fp['hash'][:16]})"
                )

        import urllib.error

        try:
            with real_opener.open(req, timeout=30) as live_resp:
                raw_bytes = live_resp.read()
                status = int(getattr(live_resp, "status", 200))
                status_text = _resolve_status_phrase(status, getattr(live_resp, "reason", None))
                resp_hdrs = {
                    k.lower(): v
                    for k, v in live_resp.headers.items()
                    if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")
                }
        except urllib.error.HTTPError as http_err:
            raw_bytes = http_err.read()
            status = int(http_err.code)
            status_text = _resolve_status_phrase(status, getattr(http_err, "reason", None))
            resp_hdrs = {
                k.lower(): v
                for k, v in (http_err.headers.items() if http_err.headers else [])
                if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")
            }

        ct = resp_hdrs.get("content-type", "")
        is_sse = "text/event-stream" in ct.lower() or "ndjson" in ct.lower() or "jsonl" in ct.lower()
        is_binary = _is_binary_content_type(ct)

        scrubbed_fp = {
            **fp,
            "canonicalUrl": self.scrubber.scrub_url(fp["canonicalUrl"]),
            "canonicalBody": self.scrubber.scrub_json_value(fp["canonicalBody"]),
            "canonicalBodyText": self.scrubber.scrub_text(fp["canonicalBodyText"]),
        }

        if is_sse:
            decoded = self.scrubber.scrub_text(raw_bytes.decode("utf-8", errors="replace"))
            body_fields: dict[str, Any] = {
                "chunks": [{"offsetMs": 1.0, "encoding": "utf8", "data": decoded}]
            }
        elif is_binary:
            body_fields = {
                "bodyEncoding": "base64",
                "bodyText": base64.b64encode(raw_bytes).decode("ascii"),
            }
        else:
            decoded = self.scrubber.scrub_text(raw_bytes.decode("utf-8", errors="replace"))
            body_fields = {"bodyEncoding": "utf8", "bodyText": decoded}

        entry_id = f"http_{len(self.doc['httpInteractions']) + 1:03d}"
        entry: dict[str, Any] = {
            "id": entry_id,
            "kind": "http-stream" if is_sse else "http-unary",
            "recordedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "fingerprint": scrubbed_fp,
            "request": {
                "method": method.upper(),
                "url": self.scrubber.scrub_url(url),
                "headers": self.scrubber.scrub_headers(headers),
                "bodyText": self.scrubber.scrub_text(body_text),
            },
            "response": {
                "status": status,
                "statusText": status_text,
                "headers": self.scrubber.scrub_headers(resp_hdrs),
                "latencyMs": 1.0,
                **body_fields,
            },
        }
        self.doc["httpInteractions"].append(entry)
        self.dirty = True
        return _ReplayedHttpResponse(raw_bytes, status, resp_hdrs, url, status_text=status_text)

    def save(self) -> None:
        if not self.dirty:
            return
        parent = os.path.dirname(self.cassette_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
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
    scrub: bool = True,
) -> Iterator[AgentVcrCassette]:
    cas = AgentVcrCassette(cassette_path, mode=mode, url_match_scope=url_match_scope, scrub=scrub)
    previous_opener = getattr(urllib.request, "_opener", None)
    real_opener = previous_opener if previous_opener is not None else urllib.request.build_opener()
    vcr_opener = urllib.request.build_opener(_AgentVcrUrllibHandler(cas, real_opener))
    urllib.request.install_opener(vcr_opener)
    try:
        yield cas
    finally:
        urllib.request.install_opener(previous_opener)  # type: ignore[arg-type]
        cas.save()
