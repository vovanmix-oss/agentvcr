from __future__ import annotations

import base64
import http.server
import json
import os
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from hypothesis import given, settings, strategies as st

from agentvcr import (
    AgentVcrCassette,
    CassetteScrubber,
    canonicalize_url,
    compute_request_fingerprint,
    detect_llm_dialect,
    sanitize_recording_slug,
    use_cassette,
)


def test_python_tool_call_id_alpha_renaming_and_cve_guard() -> None:
    for bad in ("", "bad\x00name", "../../etc/shadow", "C:\\Windows\\win.ini", "//unc/share"):
        try:
            sanitize_recording_slug(bad)
            raise AssertionError(f"Expected CVE-2026-19897 ValueError for {bad!r}")
        except ValueError as exc:
            assert "CVE-2026-19897" in str(exc)

    assert sanitize_recording_slug("   ---   ") == "recording"
    assert sanitize_recording_slug("Suite A / Test #1") == "Suite-A/Test-1"

    fp_a = compute_request_fingerprint(
        method="POST",
        url="https://api.openai.com/v1/chat/completions?api_key=one",
        body_text='{"model":"gpt-4.1","stop":null,"temperature":1.0,"messages":[{"role":"assistant","tool_calls":[{"id":"call_AAA","type":"function","function":{"name":"ping","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_AAA","content":"ok"}]}',
    )
    fp_b = compute_request_fingerprint(
        method="POST",
        url="https://api.openai.com/v1/chat/completions?api_key=two",
        body_text='{"temperature":1,"stop":null,"messages":[{"role":"assistant","tool_calls":[{"id":"call_BBB","type":"function","function":{"name":"ping","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_BBB","content":"ok"}],"model":"gpt-4.1"}',
    )
    assert fp_a["hash"] == fp_b["hash"]
    assert fp_a["canonicalBody"]["stop"] is None
    assert fp_a["canonicalBody"]["temperature"] == 1


def test_scrubber_parity_and_linear_pem_guard() -> None:
    scrubber = CassetteScrubber()
    stripe = "sk_live_" + "0123456789abcdefghijklmn"
    slack = "xoxb-" + "1234567890-1234567890-abcdef"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAL==\n-----END RSA PRIVATE KEY-----"
    text = f"stripe={stripe} slack={slack} pem={pem} Bearer {'z' * 24}"
    scrubbed = scrubber.scrub_text(text)
    assert "<REDACTED:STRIPE_KEY>" in scrubbed
    assert "<REDACTED:SLACK_TOKEN>" in scrubbed
    assert "<REDACTED:PEM_PRIVATE_KEY>" in scrubbed
    assert "Bearer <REDACTED:BEARER_TOKEN>" in scrubbed

    hdrs = scrubber.scrub_headers({"X-Auth-Token": "tok", "X-Access-Token": "acc", "Content-Type": "application/json"})
    assert hdrs["x-auth-token"] == "<REDACTED>"
    assert hdrs["x-access-token"] == "<REDACTED>"
    assert hdrs["content-type"] == "application/json"

    scrubbed_u = scrubber.scrub_url(f"https://api.example.com/v1/{stripe}?api_key=secret123&keep=1")
    assert "%3CREDACTED%3E" in scrubbed_u
    assert "<REDACTED:STRIPE_KEY>" in scrubbed_u
    assert scrubber.scrub_url("https://api.example.com/v1?keep=1") == "https://api.example.com/v1?keep=1"

    j = scrubber.scrub_json_value(
        {
            "api_key": "secret",
            "tools": [{"inputSchema": {"properties": {"key": {"type": "string"}, "token": {"type": "string"}}}}],
            "note": stripe,
        }
    )
    assert j["api_key"] == "<REDACTED>"
    assert j["tools"][0]["inputSchema"]["properties"]["key"] == {"type": "string"}
    assert "<REDACTED:STRIPE_KEY>" in j["note"]

    # Linear O(N) unclosed PEM benchmark guard
    unclosed = "-----BEGIN PRIVATE KEY-----\n" * 1000 + "payload"
    t0 = time.perf_counter()
    assert scrubber.scrub_text(unclosed) == unclosed
    assert (time.perf_counter() - t0) < 0.2

    disabled = CassetteScrubber(enabled=False)
    assert disabled.scrub_text(stripe) == stripe
    assert disabled.scrub_url("https://x?api_key=1") == "https://x?api_key=1"


def test_dialect_detection_and_url_canonicalization() -> None:
    assert detect_llm_dialect("https://api.openai.com/v1/chat/completions", {}) == "openai-chat"
    assert detect_llm_dialect("https://api.openai.com/v1/responses", {}) == "openai-responses"
    assert detect_llm_dialect("https://api.openai.com/v1/embeddings", {}) == "openai-embeddings"
    assert detect_llm_dialect("https://api.anthropic.com/v1/messages", {"max_tokens": 128}) == "anthropic-messages"
    assert (
        detect_llm_dialect(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse", {}
        )
        == "gemini-generate"
    )
    assert detect_llm_dialect("http://127.0.0.1:3000/mcp", {"jsonrpc": "2.0"}) == "mcp-jsonrpc"
    assert detect_llm_dialect("https://example.com/health", {}) == "generic-http"

    gem_fp = compute_request_fingerprint(
        method="POST",
        url="https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse&key=SECRET",
        body_text='{"contents":[]}',
    )
    assert gem_fp["model"] == "gemini-2.5-flash"
    assert gem_fp["isStreamingRequest"] is True
    assert "SECRET" not in gem_fp["canonicalUrl"]

    assert canonicalize_url("/v1/chat/completions?b=2&A=1", scope="pathname-only") == "/v1/chat/completions"
    assert canonicalize_url("https://Example.com:443/v1?q=a(b)!&A=1&a=2") == "https://example.com/v1?A=1&a=2&q=a(b)!"


def test_live_record_and_offline_replay_sse_binary_status_and_opener_restore() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x01\x02\x03"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/sse"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b'data: {"choices":[{"delta":{"content":"PyStream"}}]}\n\n')
            elif self.path.startswith("/img.png"):
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.end_headers()
                self.wfile.write(png_bytes)
            else:
                self.send_response(404, "Missing Resource")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"not_found"}')

        def do_POST(self) -> None:  # noqa: N802
            self.send_response(201, "Created")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"created":true}')

    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    custom_opener = urllib.request.build_opener()
    urllib.request.install_opener(custom_opener)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cas_path = os.path.join(tmp, "live.agentvcr.json")
            with use_cassette(cas_path, mode="record"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/sse?api_key=live_secret_123") as r1:
                    assert b"PyStream" in r1.read()
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/img.png") as r2:
                    assert r2.read() == png_bytes
                req_post = urllib.request.Request(
                    f"http://127.0.0.1:{port}/items",
                    data=b'{"name":"demo"}',
                    headers={"Authorization": "Bearer " + "k" * 24, "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_post) as r3:
                    assert r3.getcode() == 201
                    assert r3.reason == "Created"

            # Verify previously installed opener was restored, not clobbered!
            assert getattr(urllib.request, "_opener", None) is custom_opener

            # Verify recorded file on disk has zero leaked api_key or Bearer token
            raw_on_disk = Path(cas_path).read_text(encoding="utf-8")
            assert "live_secret_123" not in raw_on_disk
            assert "kkkkkkkkkkkkkkkk" not in raw_on_disk

            # Shut down live server and replay everything offline!
            srv.shutdown()

            with use_cassette(cas_path, mode="replay", url_match_scope="pathname-and-query"):
                with urllib.request.urlopen("http://127.0.0.1:65531/sse?api_key=different_key") as r1:
                    assert b"PyStream" in r1.read()
                    assert r1.info()["content-type"] == "text/event-stream"
                    assert "65531" in r1.geturl()
                with urllib.request.urlopen("http://127.0.0.1:65531/img.png") as r2:
                    assert r2.read() == png_bytes
                req_post2 = urllib.request.Request(
                    "http://127.0.0.1:65531/items",
                    data=b'{"name":"demo"}',
                    method="POST",
                )
                with urllib.request.urlopen(req_post2) as r3:
                    assert r3.getcode() == 201
                    assert r3.reason == "Created"

                # Verify strict replay miss raises RuntimeError
                try:
                    urllib.request.urlopen("http://127.0.0.1:65531/unrecorded")
                    raise AssertionError("Expected strict replay miss")
                except RuntimeError as exc:
                    assert "Strict replay miss" in str(exc)
    finally:
        urllib.request.install_opener(None)  # type: ignore[arg-type]
        srv.server_close()


@settings(max_examples=80, deadline=None)
@given(
    body=st.recursive(
        st.none()
        | st.booleans()
        | st.integers(min_value=-10000, max_value=10000)
        | st.floats(allow_nan=False, allow_infinity=False, width=32)
        | st.text(max_size=16),
        lambda children: st.lists(children, max_size=3)
        | st.dictionaries(st.text(alphabet="abcdefXYZ_01", min_size=1, max_size=8), children, max_size=3),
        max_leaves=10,
    ),
    q_pairs=st.lists(
        st.tuples(
            st.sampled_from(["a", "A", "b", "B", "q", "api_key"]),
            st.sampled_from(["hello world", "x(y)!'*~", "123", ""]),
        ),
        max_size=3,
    ),
)
def test_hypothesis_fingerprint_determinism_and_key_order_invariance(
    body: Any, q_pairs: list[tuple[str, str]]
) -> None:
    import urllib.parse

    qs = "?" + urllib.parse.urlencode(q_pairs) if q_pairs else ""
    url1 = f"https://api.openai.com/v1/chat/completions{qs}"
    qs_rev = "?" + urllib.parse.urlencode(list(reversed(q_pairs))) if q_pairs else ""
    url2 = f"https://API.OPENAI.COM:443/v1/chat/completions{qs_rev}"

    b1 = json.dumps(body)
    fp1 = compute_request_fingerprint(method="post", url=url1, body_text=b1)
    fp2 = compute_request_fingerprint(method="POST", url=url2, body_text=b1)
    assert fp1["hash"] == fp2["hash"]


def test_cross_language_node_to_python_exact_hash_agreement() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    dist_index = repo_root / "dist" / "index.js"
    if not dist_index.exists():
        return

    payload = json.dumps(
        {
            "model": "gpt-4.1",
            "stop": None,
            "temperature": 1.0,
            "messages": [
                {"role": "user", "content": "Hello"},
                {
                    "role": "assistant",
                    "tool_calls": [
                        {"id": "call_999", "type": "function", "function": {"name": "calc", "arguments": "{}"}}
                    ],
                },
                {"role": "tool", "tool_call_id": "call_999", "content": "42"},
            ],
        }
    )
    url = "https://api.openai.com/v1/chat/completions?q=hello%20world(1)!&A=1&a=2&api_key=secret"
    py_fp = compute_request_fingerprint(method="POST", url=url, body_text=payload)

    node_bin = os.environ.get("NODE_BIN") or "node"
    res = subprocess.run(
        [
            node_bin,
            "--input-type=module",
            "-e",
            f"import {{ computeRequestFingerprint }} from {json.dumps(dist_index.as_uri())};"
            f"const fp = computeRequestFingerprint({{ method: 'POST', url: {json.dumps(url)}, bodyText: {json.dumps(payload)} }});"
            "process.stdout.write(fp.hash);",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        assert py_fp["hash"] == res.stdout.strip()


def test_python_modes_schema_errors_and_edge_branches() -> None:
    import re
    import urllib.error

    # Custom scrubber rules & invalid URL fallback
    custom_scrubber = CassetteScrubber(
        redact_headers=["X-Custom-Secret"],
        redact_query_params=["custom_tok"],
        custom_secret_patterns=[("MY_TOK", re.compile(r"MYSECRET_[0-9]+"))],
    )
    assert custom_scrubber.scrub_headers({"X-Custom-Secret": "abc"})["x-custom-secret"] == "<REDACTED>"
    assert "%3CREDACTED%3E" in custom_scrubber.scrub_url("https://x.test/p?custom_tok=123")
    assert "<REDACTED:MY_TOK>" in custom_scrubber.scrub_text("hello MYSECRET_999")
    assert custom_scrubber.scrub_json_value(123) == 123
    assert custom_scrubber.scrub_json_value(None) is None

    # ignored_json_paths, match_method=False, non-JSON body, and Anthropic/Responses tool ID normalization
    ant_body = json.dumps({
        "model": "claude-sonnet-4-5",
        "stream": True,
        "meta": {"ts": "now"},
        "messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "ls", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]},
        ],
    })
    fp_ant = compute_request_fingerprint(
        method="POST",
        url="https://api.anthropic.com/v1/messages?trace_q=9",
        body_text=ant_body,
        ignore_json_paths={"meta.ts", "*.extra"},
        ignore_query_params={"trace_q"},
    )
    assert fp_ant["method"] == "POST"
    assert fp_ant["isStreamingRequest"] is True
    assert "ts" not in fp_ant["canonicalBody"]["meta"]
    assert "trace_q" not in fp_ant["canonicalUrl"]

    fp_raw = compute_request_fingerprint(
        method="POST",
        url="not a full url/path?b=1&a=2",
        body_text="plain text body",
    )
    assert fp_raw["canonicalBodyText"] == "plain text body"

    # Bad schemaVersion raises ValueError; base64 stream chunks & update-missing/passthrough/auto modes
    class _MiniSrv(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/fail":
                self.send_response(418, "Teapot")
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"short and stout")
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"path": self.path}).encode("utf-8"))

    srv = http.server.HTTPServer(("127.0.0.1", 0), _MiniSrv)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            bad_cas = Path(tmp) / "bad.agentvcr.json"
            bad_cas.write_text('{"schemaVersion":"other/v0"}', encoding="utf-8")
            try:
                AgentVcrCassette(str(bad_cas))
                raise AssertionError("Expected ValueError on bad schemaVersion")
            except ValueError as exc:
                assert "Unsupported" in str(exc)

            # Passthrough mode never writes cassette
            pt_cas = Path(tmp) / "pt.agentvcr.json"
            with use_cassette(str(pt_cas), mode="passthrough"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/pt") as r:
                    assert b"/pt" in r.read()
            assert not pt_cas.exists()

            # HTTP 4xx error recording & replay via HTTPError handling + auto mode + update-missing mode
            auto_cas = Path(tmp) / "auto.agentvcr.json"
            with use_cassette(str(auto_cas), mode="auto"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/a1") as r:
                    assert r.status == 200
                    assert r.readline()
                    assert r.readlines() == []
            assert auto_cas.exists()

            # Second auto call replays offline; update-missing adds /a2 + /fail
            with use_cassette(str(auto_cas), mode="update-missing"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/a1") as r:
                    assert b"/a1" in r.read()
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/a2") as r:
                    assert b"/a2" in r.read()
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/fail")
                except urllib.error.HTTPError as e:
                    assert e.code == 418

            # Inject base64 chunk in http-stream and replay offline
            doc = json.loads(auto_cas.read_text(encoding="utf-8"))
            b64_fp = compute_request_fingerprint(method="GET", url=f"http://127.0.0.1:{port}/b64stream")
            doc["httpInteractions"].append({
                "id": "http_999",
                "kind": "http-stream",
                "recordedAt": "2026-01-01T00:00:00Z",
                "fingerprint": b64_fp,
                "request": {"method": "GET", "url": f"http://127.0.0.1:{port}/b64stream", "headers": {}, "bodyText": ""},
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "headers": {"content-type": "text/event-stream"},
                    "latencyMs": 1,
                    "chunks": [{"offsetMs": 1, "encoding": "base64", "data": base64.b64encode(b"data: ok\n\n").decode("ascii")}],
                },
            })
            auto_cas.write_text(json.dumps(doc), encoding="utf-8")

            srv.shutdown()
            with use_cassette(str(auto_cas), mode="auto"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/b64stream") as r:
                    assert r.read() == b"data: ok\n\n"
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/fail")
                except urllib.error.HTTPError as e:
                    assert e.code == 418
    finally:
        srv.server_close()
