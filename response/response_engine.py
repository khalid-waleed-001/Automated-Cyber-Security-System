from datetime import datetime, timezone

try:
    from .allowlist import PROTECTED_IPS, is_protected
except ImportError:
    from allowlist import PROTECTED_IPS, is_protected


def decide_response(
    risk_score,
    source_ip="Unknown",
    allowed_ips=None
):
    """
    Determine the automated response action based on risk score and IP allowlist.
    """
    # Validate risk_score
    try:
        risk_score = float(risk_score)
    except (ValueError, TypeError):
        raise ValueError(f"Invalid risk_score: {risk_score}. Must be a number.")

    if not (0.0 <= risk_score <= 100.0):
        raise ValueError(
            f"risk_score must be between 0 and 100, got {risk_score}."
        )

    # Normalize IP string
    source_ip = str(source_ip).strip() if source_ip else "Unknown"

    # Check allowlist (uses allowlist.py by default, or custom list if passed)
    protected = (
        source_ip in allowed_ips
        if allowed_ips is not None
        else is_protected(source_ip)
    )

    if protected:
        decision = {
            "action": "PROTECTED",
            "severity": "NONE",
            "reason": "IP is on the allowlist",
        }
    elif risk_score >= 80:
        decision = {
            "action": "CONTAINMENT_REVIEW",
            "severity": "HIGH",
            "reason": "High predicted risk",
        }
    elif risk_score >= 30:
        decision = {
            "action": "APPROVAL_REQUIRED",
            "severity": "MEDIUM",
            "reason": "Medium predicted risk",
        }
    else:
        decision = {
            "action": "MONITOR",
            "severity": "LOW",
            "reason": "Low predicted risk",
        }

    return {
        "source_ip": source_ip,
        "risk_score": risk_score,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **decision,
    }


def handle_scan_result(scan_result, allowed_ips=None):
    """
    Accepts the dictionary returned by scanner.scan_event()
    and attaches the recommended response decision.
    """
    if not isinstance(scan_result, dict):
        raise TypeError("scan_result must be a dictionary.")

    risk_score = scan_result.get("risk_score", 0.0)
    source_ip = scan_result.get("source_ip", "Unknown")

    return decide_response(
        risk_score=risk_score,
        source_ip=source_ip,
        allowed_ips=allowed_ips,
    )


# =====================================
# TEST RESPONSE ENGINE
# =====================================

if __name__ == "__main__":
    test_cases = [
        {"source_ip": "127.0.0.1", "risk_score": 95.0},
        {"source_ip": "192.168.56.1", "risk_score": 85.0},
        {"source_ip": "192.168.101.4", "risk_score": 88.5},
        {"source_ip": "192.168.101.4", "risk_score": 45.0},
        {"source_ip": "192.168.101.4", "risk_score": 0.0},
    ]

    print("\n========== RESPONSE ENGINE TESTS ==========")
    for case in test_cases:
        result = decide_response(**case)
        print(result)