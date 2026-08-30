import requests
import time
import json

PDP_URL = "http://127.0.0.1:5000/authorize"

def simulate_brute_force():
    print("\n[!] Starting Brute-Force Attack Simulation...")
    # Attempting to guess credentials/roles for high-security resource d001
    fake_users = [f"u00{i}" for i in range(4, 15)]
    operations = ["Read", "Configure", "Delete", "Write", "Execute"]

    for user in fake_users:
        for op in operations:
            payload = {"user_id": user, "device_id": "d001", "operation": op}
            try:
                res = requests.post(PDP_URL, json=payload, timeout=2)
                data = res.json()
                print(f"  [ATTACK] User: {user} | Op: {op:9s} => Decision: {data['decision']} ({data['reason']})")
            except Exception as e:
                print(f"  [ERROR] Request failed: {e}")
            time.sleep(0.1)

def simulate_replay_attack():
    print("\n[!] Starting Replay Attack Simulation...")
    # Capture a valid payload
    valid_payload = {"user_id": "u002", "device_id": "d002", "operation": "Read"}
    
    print("  [CAPTURE] Intercepted valid payload:", json.dumps(valid_payload))
    print("  [REPLAY] Re-sending captured payload 5 times rapidly...")
    
    for i in range(1, 6):
        try:
            res = requests.post(PDP_URL, json=valid_payload, timeout=2)
            data = res.json()
            print(f"  [REPLAY #{i}] Decision: {data['decision']} | Reason: {data['reason']}")
        except Exception as e:
            print(f"  [ERROR] Replay failed: {e}")
        time.sleep(0.05)

if __name__ == "__main__":
    simulate_brute_force()
    simulate_replay_attack()