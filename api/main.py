from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from scanner import scan_event
from response import (
    handle_scan_result,
    simulate_firewall_action,
    rollback_action,
)
from database.db import (
    initialize_database,
    save_incident,
    get_incidents,
)

app = FastAPI(
    title="Automated Cybersecurity System",
    description="AI-Based Intrusion Detection and Response API",
    version="1.0",
)


# =====================================
# 1. REQUEST MODELS
# =====================================

class SecurityEvent(BaseModel):
    source_ip: str = Field(..., example="192.168.101.4")
    event_type: str = Field(..., example="network_activity")
    features: dict[str, float]


class RollbackRequest(BaseModel):
    source_ip: str = Field(..., example="192.168.101.4")
    reason: str = Field(default="Manual rollback requested")


# =====================================
# 2. STARTUP
# =====================================

@app.on_event("startup")
def startup():
    initialize_database()


# =====================================
# 3. API ENDPOINTS
# =====================================

@app.get("/")
def home():
    return {
        "message": "Cybersecurity API is running",
        "status": "OK",
    }


@app.post("/analyze")
def analyze_event(event: SecurityEvent):
    try:
        # 1. Run full scanner pipeline (extract features + AI prediction)
        scan_result = scan_event(event.model_dump())

        # 2. Decide automated response (checks allowlist.py automatically)
        decision = handle_scan_result(scan_result)
        action = decision["action"]

        # 3. Trigger simulated firewall action if high risk
        firewall_result = None
        if action == "CONTAINMENT_REVIEW":
            firewall_result = simulate_firewall_action(
                ip=scan_result["source_ip"],
                reason=decision["reason"],
            )

        # 4. Save incident to database
        save_incident(
            source_ip=scan_result["source_ip"],
            attack_type=scan_result["event_type"],
            risk_score=scan_result["risk_score"],
            prediction=scan_result["prediction"],
            action=action,
            status="Recorded",
        )

        return {
            "event_id": scan_result["event_id"],
            "timestamp": scan_result["timestamp"],
            "source_ip": scan_result["source_ip"],
            "prediction": scan_result["prediction"],
            "risk_score": scan_result["risk_score"],
            "decision": decision,
            "firewall_action": firewall_result,
        }

    except FileNotFoundError:
        raise HTTPException(
            status_code=503,
            detail="AI model not trained yet",
        )
    except (ValueError, TypeError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Internal server error: {error}",
        )


@app.post("/rollback")
def trigger_rollback(request: RollbackRequest):
    try:
        result = rollback_action(
            ip=request.source_ip,
            reason=request.reason,
        )
        return result
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Rollback error: {error}",
        )


@app.get("/incidents")
def incidents():
    return {
        "incidents": get_incidents()
    }