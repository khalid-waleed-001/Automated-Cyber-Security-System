from datetime import datetime, timezone

try:
    from .allowlist import is_protected
except ImportError:
    from allowlist import is_protected


def simulate_firewall_action(ip, reason="High predicted risk"):
    """
    Simulates a temporary firewall containment request for a suspicious IP.
    Never modifies the actual system firewall.
    """
    ip = str(ip).strip() if ip else "Unknown"
    timestamp = datetime.now(timezone.utc).isoformat()

    # Safety check: never block allowlisted/protected IPs
    if is_protected(ip):
        print("--------------------------------")
        print("SIMULATED FIREWALL RESPONSE")
        print(f"IP: {ip}")
        print("Action: SKIPPED (IP is protected on allowlist)")
        print("No actual firewall changes were made.")
        print("--------------------------------")

        return {
            "success": False,
            "mode": "simulation",
            "action": "SKIPPED_PROTECTED_IP",
            "ip": ip,
            "reason": "IP is on the allowlist",
            "timestamp": timestamp,
        }

    print("--------------------------------")
    print("SIMULATED FIREWALL RESPONSE")
    print(f"Suspicious IP: {ip}")
    print(f"Reason: {reason}")
    print("Action: Would request temporary containment")
    print("No actual firewall changes were made.")
    print("--------------------------------")

    return {
        "success": True,
        "mode": "simulation",
        "action": "SIMULATED_CONTAINMENT",
        "ip": ip,
        "reason": reason,
        "timestamp": timestamp,
    }


# =====================================
# TEST FIREWALL ACTION
# =====================================

if __name__ == "__main__":
    print("\n========== FIREWALL ACTION TESTS ==========")
    print(simulate_firewall_action("127.0.0.1"))
    print(simulate_firewall_action("192.168.101.4", reason="High predicted risk"))