
from datetime import datetime, timezone

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.security import scan_prompt, redact_sensitive_data

app = FastAPI(
    title="AgentGuard AI",
    description="AI Security and Observability Platform",
    version="1.0.0"
)


class ScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)


class RedactRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)

@app.get("/")
def home():
    return {
        "message": "Welcome to AgentGuard AI",
        "status": "Running",
        "project": "AI Security and Observability Platform"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.post("/scan")
def scan_user_prompt(request: ScanRequest):
    result = scan_prompt(request.prompt)

    return {
        "project": "AgentGuard AI",
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        **result
    }

@app.post("/redact")
def redact_user_data(request: RedactRequest):
    result = redact_sensitive_data(request.text)

    return {
        "project": "AgentGuard AI",
        **result
    }