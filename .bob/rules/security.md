# Security Rules for Prompt Firewall Project

These rules apply to every task in this project. Bob must not generate code that violates them.

## Input Handling
- All user inputs must be treated as untrusted
- Never interpolate raw user input into log messages, error responses, or file paths
- Use parameterized inputs for all external calls (API requests, database queries)

## Logging and Data Protection
- Never log raw user prompts or request bodies
- Log only metadata: timestamp, request ID, verdict, confidence level
- Use structured logging with Python logging module
- Sensitive data must be redacted before any output operation

## Authentication and Secrets
- Never hardcode API keys, tokens, or credentials in source code
- Use environment variables for all secrets
- Document required environment variables in a .env.example file

## Output Sanitization
- All API responses must follow a strict schema (no dynamic fields from user input)
- Error messages must not expose internal system details, stack traces, or configuration

## Compliance
- OWASP ASVS Level 1: All controls applicable to a web API
- CWE Top 25: Prevent all applicable weakness patterns
- NIST SP 800-53 SC-28: Protect sensitive information at rest