from datetime import datetime, timezone


def rollback_action(ip, reason="Manual rollback requested"):
    """
    Simulates rolling back a previous firewall containment action for an IP.
    Never modifies the actual system firewall.
    """
    ip = str(ip).strip() if ip else "Unknown"
    timestamp = datetime.now(timezone.utc).isoformat()

    print("--------------------------------")
    print("SIMULATED ROLLBACK RESPONSE")
    print(f"IP: {ip}")
    print(f"Reason: {reason}")
    print("Action: Would remove temporary containment rule")
    print("No actual firewall changes were made.")
    print("--------------------------------")

    return {
        "success": True,
        "mode": "simulation",
        "action": "SIMULATED_ROLLBACK",
        "message": "Simulation rollback completed",
        "ip": ip,
        "reason": reason,
        "timestamp": timestamp,
    }


# =====================================
# TEST ROLLBACK ACTION
# =====================================

if __name__ == "__main__":
    print("\n========== ROLLBACK ACTION TEST ==========")
    print(rollback_action("192.168.101.4", reason="False positive confirmed"))