import requests
import time
import statistics

PDP_URL = "http://127.0.0.1:5000/authorize"

# Sample rotation of test payloads simulating different users and permissions
PAYLOADS = [
    {"user_id": "u001", "device_id": "d001", "operation": "Configure"},
    {"user_id": "u002", "device_id": "d002", "operation": "Read"},
    {"user_id": "u003", "device_id": "d001", "operation": "Delete"},
    {"user_id": "u002", "device_id": "d003", "operation": "Write"}
]

def run_benchmark(num_requests=100):
    print(f"\n[+] Initializing ABAC Performance Benchmark ({num_requests} requests)...")
    latencies = []
    success_count = 0
    error_count = 0

    start_total = time.time()

    for i in range(num_requests):
        payload = PAYLOADS[i % len(PAYLOADS)]
        req_start = time.time()
        try:
            response = requests.post(PDP_URL, json=payload, timeout=3)
            req_end = time.time()
            
            if response.status_code == 200:
                # Calculate latency in milliseconds
                latencies.append((req_end - req_start) * 1000)
                success_count += 1
            else:
                error_count += 1
        except requests.exceptions.RequestException:
            error_count += 1

    end_total = time.time()
    total_time = end_total - start_total

    if not latencies:
        print("[-] Benchmark failed: No successful responses received from PDP.")
        return

    # Print out detailed report metrics
    print("\n" + "="*50)
    print(f"{'ABAC PDP PERFORMANCE BENCHMARK REPORT':^50}")
    print("="*50)
    print(f"Total Requests Sent   : {num_requests}")
    print(f"Successful Requests   : {success_count}")
    print(f"Failed / Errors       : {error_count}")
    print(f"Total Execution Time  : {total_time:.4f} seconds")
    print(f"System Throughput     : {num_requests / total_time:.2f} req/sec")
    print("-" * 50)
    print(f"Minimum Latency       : {min(latencies):.2f} ms")
    print(f"Maximum Latency       : {max(latencies):.2f} ms")
    print(f"Average Latency       : {statistics.mean(latencies):.2f} ms")
    print(f"Median Latency        : {statistics.median(latencies):.2f} ms")
    print("="*50)

if __name__ == "__main__":
    run_benchmark(100)