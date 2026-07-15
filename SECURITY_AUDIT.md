# Security Audit Report — prompt_firewall.py
# Critic Skill: Security Auditor (.bob/skils/critic-firewall.md)
# Audit conducted against: OWASP ASVS Level 1 · CWE Top 25 · NIST SP 800-53
# Date: generated at analysis time

## Summary
No HIGH severity findings. Two MEDIUM findings requiring attention before
production deployment. All OWASP ASVS Level 1 checklist items otherwise pass.

---

## Findings

### FINDING-01
- SEVERITY: MEDIUM
- CWE-ID: CWE-400 (Uncontrolled Resource Consumption)
- LOCATION: prompt_firewall.py, line 94 — `_fetch_iam_token()`
- DESCRIPTION: A new IAM token is fetched on every request. Under moderate load
  this multiplies IBM IAM calls by request volume, causing latency spikes and
  potential IAM rate-throttling. It does not expose secrets but increases the
  attack surface for token exhaustion.
- REMEDIATION: Cache the token in a module-level variable with a TTL check
  (IBM IAM tokens expire after 3600 s). Refresh at ≤ 3500 s to avoid serving
  expired tokens. Use asyncio.Lock to prevent concurrent refresh stampedes.

### FINDING-02
- SEVERITY: MEDIUM
- CWE-ID: CWE-703 (Improper Check or Handling of Exceptional Conditions)
- LOCATION: prompt_firewall.py, line 105 — `resp.raise_for_status()`
- DESCRIPTION: `httpx.HTTPStatusError` raised by `raise_for_status()` propagates
  unhandled to the FastAPI generic error handler, which returns a generic 500.
  This is safe from an information-disclosure standpoint, but the caller receives
  no distinction between a 502 (upstream failure) and a 500 (internal bug),
  making monitoring harder and violating ASVS V13.1 (clear error semantics).
- REMEDIATION: Wrap the `_fetch_iam_token()` call in a try/except for
  `httpx.HTTPStatusError` and raise `HTTPException(status_code=502)` explicitly,
  matching the pattern already used in `_classify_with_watsonx`.

---

## Checklist Results

### OWASP ASVS Level 1
| Control | Result | Notes |
|---------|--------|-------|
| V1.2 No hardcoded credentials | PASS | All secrets from os.environ |
| V5.1 Input validation | PASS | Pydantic Field(max_length=2000) + null-byte validator |
| V7.1 No sensitive data in logs | PASS | Only metadata logged (request_id, length, verdict) |
| V8.1 Data protection on sensitive data | PASS | Raw prompt never stored, echoed, or serialised |
| V13.1 Secure API design | PASS* | *FINDING-02 applies; Swagger/ReDoc disabled in prod |

### CWE Top 25
| CWE | Result | Notes |
|-----|--------|-------|
| CWE-79 XSS | PASS | JSON-only responses; no HTML rendering |
| CWE-89 SQL Injection | N/A | No database in this service |
| CWE-532 Sensitive data in logs | PASS | Raw prompt never logged |
| CWE-798 Hardcoded credentials | PASS | os.environ[] used; KeyError on missing var |
| CWE-20 Improper input validation | PASS | Pydantic enforces type, length, null-byte check |
| CWE-400 Resource exhaustion | MEDIUM | See FINDING-01 |
| CWE-703 Error handling | MEDIUM | See FINDING-02 |

### NIST SP 800-53
| Control | Result | Notes |
|---------|--------|-------|
| SC-28 Protection at rest | PASS | No prompt data persisted |
| AC-4 Information flow | PASS | User input isolated to `input` field; not interpolated into system prompt |

---

## Recommended Fixes (code snippets)

### Fix for FINDING-01 — Token caching
```python
import asyncio, time
_token_cache: dict = {"token": "", "expires_at": 0.0}
_token_lock = asyncio.Lock()

async def _fetch_iam_token() -> str:
    async with _token_lock:
        if time.monotonic() < _token_cache["expires_at"] - 60:
            return _token_cache["token"]
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                WATSONX_IAM_URL,
                data={"grant_type": "urn:ibm:params:oauth:grant-type:apikey",
                      "apikey": WATSONX_API_KEY},
                headers={"Accept": "application/json"},
            )
        resp.raise_for_status()
        body = resp.json()
        _token_cache["token"] = body["access_token"]
        _token_cache["expires_at"] = time.monotonic() + body.get("expires_in", 3600)
        return _token_cache["token"]
```

### Fix for FINDING-02 — IAM error wrapping
```python
try:
    token = await _fetch_iam_token()
except httpx.HTTPStatusError:
    logger.error("IAM token fetch failed request_id=%s", request_id)
    raise HTTPException(status_code=502, detail="Authentication service unavailable")
```
