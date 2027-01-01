from __future__ import annotations

import os
import tempfile
import urllib.request

from agentvcr import compute_request_fingerprint, sanitize_recording_slug, use_cassette


def test_python_tool_call_id_alpha_renaming_and_cve_guard() -> None:
    try:
        sanitize_recording_slug("../../etc/shadow")
        raise AssertionError("Expected CVE-2026-19897 ValueError")
    except ValueError as exc:
        assert "CVE-2026-19897" in str(exc)

    fp_a = compute_request_fingerprint(
        method="POST",
        url="https://api.openai.com/v1/chat/completions?api_key=one",
        body_text='{"model":"gpt-4.1","messages":[{"role":"assistant","tool_calls":[{"id":"call_AAA","type":"function","function":{"name":"ping","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_AAA","content":"ok"}]}',
    )
    fp_b = compute_request_fingerprint(
        method="POST",
        url="https://api.openai.com/v1/chat/completions?api_key=two",
        body_text='{"messages":[{"role":"assistant","tool_calls":[{"id":"call_BBB","type":"function","function":{"name":"ping","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_BBB","content":"ok"}],"model":"gpt-4.1"}',
    )
    assert fp_a["hash"] == fp_b["hash"]


def test_python_replays_preexisting_agentvcr_cassette_offline() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cas_path = os.path.join(tmp, "shared.agentvcr.json")
        fp = compute_request_fingerprint(
            method="POST",
            url="https://api.openai.com/v1/chat/completions",
            body_text='{"model":"gpt-4.1-mini","stream":true,"messages":[{"role":"user","content":"cross-lang"}]}',
        )
        import json

        with open(cas_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "schemaVersion": "agentvcr/v1",
                    "name": "shared",
                    "createdAt": "2026-12-31T00:00:00Z",
                    "updatedAt": "2026-12-31T00:00:00Z",
                    "httpInteractions": [
                        {
                            "id": "http_001",
                            "kind": "http-stream",
                            "recordedAt": "2026-12-31T00:00:00Z",
                            "fingerprint": fp,
                            "request": {
                                "method": "POST",
                                "url": "https://api.openai.com/v1/chat/completions",
                                "headers": {},
                                "bodyText": "",
                            },
                            "response": {
                                "status": 200,
                                "statusText": "OK",
                                "headers": {"content-type": "text/event-stream"},
                                "latencyMs": 1,
                                "chunks": [
                                    {
                                        "offsetMs": 1,
                                        "encoding": "utf8",
                                        "data": 'data: {"choices":[{"delta":{"content":"Shared TS<->Py cassette!"}}]}\n\n',
                                    }
                                ],
                            },
                        }
                    ],
                    "mcpExchanges": [],
                },
                f,
            )

        with use_cassette(cas_path, mode="replay"):
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=b'{"messages":[{"content":"cross-lang","role":"user"}],"model":"gpt-4.1-mini","stream":true}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                data = resp.read().decode("utf-8")
                assert "Shared TS<->Py cassette!" in data
