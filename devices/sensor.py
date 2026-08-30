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

def read_temperature():
    return 22.5  # simulated sensor reading

if __name__ == "__main__":
    result = check_access("u002", "d002", "Read")
    print(f"[Temperature Sensor d002] Decision: {result['decision']} | Reason: {result['reason']}")

    if result["decision"] == "Permit":
        temp = read_temperature()
        print(f"[Temperature Sensor d002] Reading: {temp}°C")
    else:
        print("[Temperature Sensor d002] Action blocked.")