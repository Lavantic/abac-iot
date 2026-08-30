import os
import requests

PDP_URL = os.getenv("PDP_URL", "http://127.0.0.1:5000/authorize")

def check_access(user_id, device_id, operation):
    payload = {"user_id": user_id, "device_id": device_id, "operation": operation}
    try:
        response = requests.post(PDP_URL, json=payload, timeout=3)
        return response.json()
    except requests.exceptions.RequestException:
        return {"decision": "Deny", "reason": "PDP unreachable — fail-closed"}

def unlock():
    print("[Smart Lock d001] 🔓 Lock disengaged.")

def lock():
    print("[Smart Lock d001] 🔒 Lock engaged.")

if __name__ == "__main__":
    result = check_access("u003", "d001", "Configure")
    print(f"[Smart Lock d001] Decision: {result['decision']} | Reason: {result['reason']}")

    if result["decision"] == "Permit":
        unlock()
    else:
        print("[Smart Lock d001] Action blocked — door remains locked.")