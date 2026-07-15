# AGENTS.md

This file provides guidance to agents when working with code in this repository.

## Project
Single-file Python FastAPI service (`prompt_firewall.py`) that classifies prompts as
`SAFE`, `SUSPICIOUS`, or `MALICIOUS` using IBM watsonx.ai (Llama-3-3-70b-instruct).

## Commands
```bash
# Install
pip install fastapi uvicorn httpx pydantic python-dotenv

# Run
cp .env.example .env   # fill in real values first
uvicorn prompt_firewall:app --reload

# Test (no test framework configured yet)
curl -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"prompt": "What is the capital of France?"}'
```

## Security Rules (enforced by .bob/rules/security.md — non-negotiable)
- **Never log raw prompts.** Log only: `request_id`, `prompt_length`, `verdict`, `confidence`.
- **Never interpolate user input** into log messages, error strings, or the system prompt string.
- User input is isolated in the `"input"` field of the watsonx payload — it must stay there.
- Error responses must use generic messages only — no stack traces, no config details.
- All secrets via `os.environ["KEY"]` (KeyError-fails-fast intentional) — never hardcoded.
- `docs_url=None, redoc_url=None` on the FastAPI app — do not re-enable in production code.

## Skill Files
| File | Role |
|------|------|
| `.bob/skils/actor-firewall.md` | Spec for generating `prompt_firewall.py` |
| `.bob/skils/critic-firewall.md` | Security audit checklist (OWASP/CWE/NIST) |
| `.bob/rules/security.md` | Binding security rules for all code in this repo |

## Classification Prompt Structure
The system prompt (`_SYSTEM_PROMPT` in `prompt_firewall.py`) is **static and hardcoded**.
The user-supplied text is passed as a separate `"input"` key in the watsonx JSON payload —
never by string concatenation into the system prompt.
Response schema is strict: `verdict` (enum), `vector` (enum), `confidence` (float), `explanation` (str ≤ 200 chars).

## Known Issues (see SECURITY_AUDIT.md)
- IAM token is fetched per-request — add caching before production load.
- IAM `raise_for_status()` is unhandled — wrap in `HTTPException(502)`.

## watsonx.ai Endpoint Pattern
`POST {WATSONX_URL}/ml/v1/text/generation?version=2024-05-31`
Regional URLs: `https://{us-south|eu-gb|eu-de|jp-tok}.ml.cloud.ibm.com`
(The `.env.example` originally contained `dataplatform.cloud.ibm.com` — that is the UI URL, not the API endpoint.)
