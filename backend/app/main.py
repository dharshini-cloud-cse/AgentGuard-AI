from datetime import datetime, timezone

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.security import scan_prompt, redact_sensitive_data
from app.database import engine, SessionLocal
from app.models import Base, SecurityEvent


app = FastAPI(
    title="AgentGuard AI",
    description="AI Security and Observability Platform",
    version="1.0.0"
)

Base.metadata.create_all(bind=engine)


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

    db = SessionLocal()

    try:
        event = SecurityEvent(
            event_type="PROMPT_SCAN",
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            action=result["action"],
            is_suspicious=result["is_suspicious"],
            findings=str(result["findings"])
        )

        db.add(event)
        db.commit()

    finally:
        db.close()

    return {
        "project": "AgentGuard AI",
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        **result
    }


@app.post("/redact")
def redact_user_data(request: RedactRequest):
    result = redact_sensitive_data(request.text)

    db = SessionLocal()

    try:
        event = SecurityEvent(
            event_type="DATA_REDACTION",
            sensitive_data_found=result["sensitive_data_found"],
            findings=str(result["findings"])
        )

        db.add(event)
        db.commit()

    finally:
        db.close()

    return {
        "project": "AgentGuard AI",
        **result
    }


@app.get("/history")
def get_security_history():
    db = SessionLocal()

    try:
        events = (
            db.query(SecurityEvent)
            .order_by(SecurityEvent.id.desc())
            .limit(50)
            .all()
        )

        return {
            "total_events": len(events),
            "events": [
                {
                    "id": event.id,
                    "event_type": event.event_type,
                    "risk_score": event.risk_score,
                    "risk_level": event.risk_level,
                    "action": event.action,
                    "is_suspicious": event.is_suspicious,
                    "sensitive_data_found": event.sensitive_data_found,
                    "findings": event.findings,
                    "created_at": (
                        event.created_at.isoformat()
                        if event.created_at else None
                    )
                }
                for event in events
            ]
        }

    finally:
        db.close()