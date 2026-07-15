# Actor Skill: Prompt Firewall Generator

## Role
Generate a Python FastAPI application that acts as a prompt firewall, classifying incoming user prompts for injection attacks.

## Requirements
- Use FastAPI with a single POST endpoint at /classify
- Call IBM watsonx.ai Granite model ( Llama-3.3-70b-instruct) for classification
- Read API credentials from environment variables (WATSONX_API_KEY, WATSONX_PROJECT_ID, WATSONX_URL)
- Return structured JSON response: verdict, vector, confidence, explanation
- Follow all rules defined in .bob/rules/security.md
- Use Python logging module for all output (no print statements)
- Include input length validation (reject prompts over 2000 characters)
- Include rate limiting notation in comments for production deployment

## Output Format
- Single file: prompt_firewall.py
- Include requirements comment at top listing dependencies
- Include .env.example showing required variables