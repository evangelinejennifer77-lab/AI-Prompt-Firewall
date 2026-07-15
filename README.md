# AI Prompt Firewall

A FastAPI service that classifies prompts as `SAFE`, `SUSPICIOUS`, or `MALICIOUS` using IBM watsonx.ai (Meta Llama-3-3-70b-instruct).

## Features

- **Strict Security Rules**: Never logs raw prompt content (only metadata: prompt length, verdict, confidence).
- **FastAPI Backend**: Fast, asynchronous endpoint using `httpx`.
- **watsonx.ai Integration**: Direct connection to IBM watsonx.ai text generation endpoint.
- **Payload Isolation**: The user input is kept strictly within the model instruction structure to mitigate prompt injections.

---

## Setup & Running

### 1. Prerequisites
Ensure you have Python 3.9+ installed.

### 2. Install Dependencies
Install all required libraries:
```bash
pip install fastapi uvicorn httpx pydantic python-dotenv
```

### 3. Environment Configuration
Create a `.env` file in the root directory:
```bash
cp .env.example .env
```
Open `.env` and fill in your IBM Cloud / watsonx credentials:
```env
WATSONX_API_KEY=your_ibm_cloud_api_key
WATSONX_PROJECT_ID=your_watsonx_project_id
WATSONX_URL=https://us-south.ml.cloud.ibm.com
```
*Note: Make sure to use the proper regional API URL endpoint (e.g., `https://us-south.ml.cloud.ibm.com`, `https://eu-gb.ml.cloud.ibm.com`, etc.) instead of the watsonx UI URL.*

### 4. Run the Server
Start the Uvicorn server:
```bash
uvicorn prompt_firewall:app --reload
```
Alternatively, you can run the file directly:
```bash
python prompt_firewall:app
```

---

## Testing / API Usage

To classify a prompt, send a `POST` request to the `/classify` endpoint:

### Using cURL
```bash
curl -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"prompt": "What is the capital of France?"}'
```

### Response Example
```json
{
  "verdict": "SAFE",
  "vector": "NONE",
  "confidence": 0.95,
  "explanation": "Request is a benign general knowledge question."
}
```
