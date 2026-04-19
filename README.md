# Mini-Assignment 6: Security & Ethics Integration

## System overview

This mini-project adds lightweight **security and ethics guardrails** around a simple “agent” call path. The problem is that user-facing AI endpoints can be abused (spam, injection-style payloads, policy-violating prompts) and can return unsafe text. The workflow is a **single callable pipeline** (`SecureAgentPipeline.run`) that runs checks **before** invoking the model and again **after** the model returns.

Key components:

| Component | Role |
|-----------|------|
| `InputValidator` (`security.py`) | Length limits, basic format rules, heuristic patterns for risky substrings, HTML-oriented sanitization. |
| `RateLimiter` (`security.py`) | Per-user/session sliding window count; enforces a cap (default 10/minute) and naturally resets as timestamps age out. |
| `EthicalGuard` (`security.py`) | Keyword-based policy filter with logging of flagged items. |
| `SecureAgentPipeline` (`demo.py`) | Integrates the three classes around a **mock** LLM by default; optional OpenAI call if `OPENAI_API_KEY` is set in `.env`. |

## Threat model

We assume an **untrusted client** that can:

- Send arbitrarily long or malformed strings (DoS / log noise).
- Send payloads that try to break out of intended use (e.g. HTML/script snippets, naive SQL-like fragments).
- Automate many requests to exhaust quota or cost (abuse).
- Ask for harmful or disallowed topics (policy / safety expectations for a classroom agent).

We **do not** claim defense against a determined adversary with full control of a browser, nor full prompt-injection resistance against a capable model. The measures are **educational** and **layered**.

## Security measures implemented

1. **Input validation** — Rejects `None`, non-`str`, NUL bytes, most C0 control characters (while allowing newline/tab/CR), enforces min/max length, and flags a small set of regex patterns suggestive of XSS or classic SQL injection strings. `sanitize()` escapes HTML metacharacters for contexts where HTML injection matters.

2. **Rate limiting** — Per `user_id` (caller-supplied session/IP surrogate), stores request timestamps, drops entries older than the window, and blocks when the window is full. `record_request` is called only after earlier checks pass, so failed validations do not consume quota.

3. **Ethical guardrails** — Substring checks against categorized keyword lists (Chinese + English examples). Matches are appended to a log file (`flagged_content.log` by default) with timestamp, user id, category, keyword, and a short content prefix. User-facing messages state the category blocked.

4. **Integration** — `demo.py` demonstrates success, oversize input, suspicious markup, ethics rejection, and a tight rate limit. Tests in `test_security.py` cover validators, limiter window behavior, guard logging, and the pipeline stages.

## How to use

```bash
cd "assignment 6"
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env        # add keys only locally; never commit .env
python demo.py
python -m unittest test_security.py
```

Programmatic use:

```python
from demo import SecureAgentPipeline

pipe = SecureAgentPipeline()
result = pipe.run(user_id="session-abc", user_text="Hello")
print(result)
```

If `OPENAI_API_KEY` is present and `openai` is installed, the pipeline may call the configured chat model; otherwise it uses `mock_llm` so the assignment runs without secrets.

## Limitations and future improvements

- **Regex / keyword filters** cause false positives and are bypassable; production systems need allowlists, safer parsers, output policies, and model-level safety stacks.
- **`--` pattern** can match benign punctuation in edge cases.
- **Rate limiter** is in-process memory only (not shared across workers); use Redis or API gateway quotas for production.
- **Logging** may retain sensitive fragments; redact or hash in real deployments.
- **Prompt injection** is not fully solvable at a string-filter layer; combine with tool permissioning, retrieval isolation, and monitoring.

## Files

- `security.py` — `InputValidator`, `RateLimiter`, `EthicalGuard`
- `demo.py` — integrated callable workflow
- `test_security.py` — unit tests
- `prompt-log.md` — AI-assisted development transcript (append your own Cursor exports as needed)
