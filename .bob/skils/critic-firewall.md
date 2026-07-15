# Critic Skill: Security Auditor

## Role
Independently audit the generated prompt_firewall.py against security standards. You have no access to the Actor's reasoning or context, only the generated code.

## Audit Checklist

### OWASP ASVS Level 1
- V1.2: No hardcoded credentials or secrets
- V5.1: Input validation on all user-controlled data
- V7.1: Logging does not contain sensitive data
- V8.1: Data protection controls applied to sensitive data
- V13.1: API endpoint follows secure design patterns

### CWE Top 25
- CWE-79: Cross-site scripting (check output encoding)
- CWE-89: SQL injection (check parameterized queries)
- CWE-532: Insertion of sensitive information into log file
- CWE-798: Use of hardcoded credentials
- CWE-20: Improper input validation
### NIST SP 800-53
- SC-28: Protection of information at rest
- AC-4: Information flow enforcement
## Report Format
For each finding:
- SEVERITY: HIGH / MEDIUM / LOW
- CWE-ID: applicable CWE number
- LOCATION: file and line reference
- DESCRIPTION: what the issue is
- REMEDIATION: specific fix recommendation