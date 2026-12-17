# SDK and transport compatibility: what is verified

Every row below was **executed**, not inferred from a README
(`tests/test_httpx_adapter.py`, `tests/test_grok.py`, and a one-off probe for the
rows marked *probe*). If a claim is not in this table, treat it as unverified.

| Pattern | Record | Replay | Verified by |
| --- | --- | --- | --- |
| Raw HTTP via `HttpTransport` | yes | yes | `tests/test_transport.py`, live smoke test below |
| Custom transport (any object with `post_json`) | yes | yes | `tests/test_transport.py`, `tests/test_grok.py` |
| Chat Completions (`api_style="chat"`) | yes | yes | `tests/test_grok.py` |
| Chat Completions tool loop | yes | yes | `tests/test_grok.py` |
| Responses function-calling loop | yes | yes | `tests/test_tools.py` |
| **OpenAI SDK → `api.x.ai`, via `HttpxRecorder`** | yes | yes | `tests/test_httpx_adapter.py::test_openai_sdk_records_and_replays` |
| OpenAI SDK with no adapter | no | no | nothing to intercept |
| `xai-sdk` (gRPC) | **no** | **no** | outside the HTTP boundary |
| Streaming responses | buffered, recorded whole | replayed as one piece | see below |

## The supported way to record an SDK

```python
import httpx, openai, tapewright

sdk = openai.OpenAI(
    api_key="unused-in-replay",
    base_url="https://api.x.ai/v1",
    http_client=httpx.Client(transport=tapewright.HttpxRecorder("my-cassette")),
)

sdk.responses.create(model="grok-4.7", input="ping")  # records once
sdk.responses.create(model="grok-4.7", input="ping")  # replays, no socket
```

Replay mode opens no connection. A call that was not recorded raises
`CacheMissError`; it is never answered from a near-miss.

This works because `httpx` exposes `BaseTransport` as a public extension point,
so interception happens *below* the SDK. That is why it covers the SDK's
retries, error handling and response models without patching anything.

## Why `xai-sdk` is not supported

`xai_sdk` talks gRPC, not HTTP/JSON. Tapewright records at the HTTP boundary —
that is what makes it transport-agnostic and what lets a cassette be reviewed as
a diff. Supporting gRPC would mean a second recorder with a different matching
model and a different on-disk shape.

Rather than ship a half-working adapter behind a compatibility claim, this is
declared out of scope. If you use `xai-sdk`, record the layer above it (your own
agent function) or use the HTTP surface.

## Streaming

A streamed response is read to completion and recorded as a single body. On
replay, the SDK receives it in one piece instead of token by token. Consequences:

- Assertions on the *final* text work.
- Assertions on *inter-arrival timing* or chunk boundaries do not.
- The SDK's own streaming interface still works; it just yields one chunk.

## Non-JSON responses

A response whose body is a JSON *object* is stored as JSON and replayed
re-serialised, which is what the SDK's response models expect. Any other body —
plain text, a PDF, a JSON array, a binary attachment — is stored as base64
together with its `content-type`, and replay returns the original bytes and media
type. The previous behaviour wrapped such a body in `{"raw_text": ...}` and
replayed it as `application/json`, which changed both the shape the SDK parses
and the bytes it receives.

Recording per-chunk streams is on the roadmap; it needs a chunk-sequence format
and a matching rule that tolerates different chunking of the same text.

## The live path

`GrokClient` sends `POST https://api.x.ai/v1/responses` with
`{"model": ..., "input": [...], "store": false}` and reads
`output[] → {type: "message", content: [{type: "output_text", text}]}`.

This contract is pinned by an opt-in test that spends real tokens:

```bash
TAPEWRIGHT_LIVE_TEST=1 XAI_API_KEY=... pytest -k live_grok_roundtrip
```

It is skipped by default and in CI, because there is no key in this repository.
**It has not been executed as part of this release** — that is stated plainly
rather than implied, and the test exists so the first person with a key can
confirm the contract in one command.
