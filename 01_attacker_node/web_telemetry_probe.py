import time
import uuid
import requests

def run_probe(target_ip, send_benign_ping=False):
    """Generates MITRE T1059 telemetry metadata and optional benign HTTP health check."""
    start_ns = time.time_ns()
    http_status = None
    
    if send_benign_ping:
        try:
            r = requests.get(f"http://{target_ip}", timeout=2)
            http_status = r.status_code
        except requests.RequestException:
            http_status = "unreachable"

    return {
        "attack_id": f"WEB-{str(uuid.uuid4())[:6]}",
        "technique_id": "T1059.001",
        "technique_name": "Web Process Telemetry Benchmark (Simulated)",
        "target_ip": target_ip,
        "expected_event_id": 1,
        "http_check": http_status,
        "trigger_timestamp": time.time(),
        "trigger_timestamp_ns": start_ns
    }
