import requests

PDP_URL = "http://127.0.0.1:5000/authorize"

def check_access(user_id, device_id, operation):
    payload = {
        "user_id": user_id,
        "device_id": device_id,
        "operation": operation
    }
    try:
        response = requests.post(PDP_URL, json=payload, timeout=3)
        result = response.json()
    except requests.exceptions.RequestException:
        return {"decision": "Deny", "reason": "PDP unreachable — fail-closed"}

    return result

if __name__ == "__main__":
    result = check_access("u002", "d002", "Configure")
    print(f"Decision: {result['decision']} | Reason: {result['reason']}")

    if result["decision"] == "Permit":
        print(">> Action performed: Configure on Temperature Sensor d002")
    else:
        print(">> Action blocked.")