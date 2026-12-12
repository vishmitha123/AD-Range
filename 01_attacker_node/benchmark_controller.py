import time
import json
import logging
import argparse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from datetime import datetime, timezone

import auth_telemetry_probe
import web_telemetry_probe
import kerberos_telemetry_probe

SIEM_API_URL = "http://100.127.153.46:8000/event"

logging.basicConfig(
    filename="controller.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def create_resilient_session():
    session = requests.Session()
    retry_strategy = Retry(total=3, backoff_factor=0.5, status_forcelist=[500, 502, 503, 504], allowed_methods=["POST"])
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

def build_stage_payload(stage_key, target_ip):
    if stage_key == "1":
        return {
            "attack_id": "RECON-01",
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
            "target_ip": target_ip,
            "trigger_timestamp": time.time(),
            "trigger_timestamp_ns": time.time_ns()
        }
    elif stage_key == "2":
        return auth_telemetry_probe.run_probe(target_ip)
    elif stage_key == "3":
        return web_telemetry_probe.run_probe(target_ip)
    elif stage_key == "4":
        return kerberos_telemetry_probe.run_probe(target_ip)
    return None

def send_telemetry_trigger(session, stage_key, target_ip, dry_run=False):
    payload = build_stage_payload(stage_key, target_ip)
    if not payload:
        print("[!] Invalid stage selection.")
        return

    msg = f"Triggering Stage {stage_key}: {payload['technique_name']} ({payload['technique_id']})"
    print(f"\n[*] {msg}")
    logging.info(msg)

    event_id_map = {"1": 1046, "2": 4625, "3": 1, "4": 4769}
    siem_event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "computer": f"node01-kali -> {target_ip}",
        "event_id": int(payload.get("expected_event_id", event_id_map.get(stage_key, 9999))),
        "event_type": f"ATTACK_TRIGGER [{payload['attack_id']}] {payload['technique_id']} - {payload['technique_name']}",
        "severity": "HIGH",
        "source": "AD-Range-Node01-Attacker"
    }

    if dry_run:
        print("[DRY-RUN] Payload generated:")
        print(json.dumps(payload, indent=4))
        return

    try:
        response = session.post(SIEM_API_URL, json=siem_event, timeout=5)
        time.sleep(0.5)
        if response.status_code == 200:
            print(f"[+] SIEM API Handshake Success: {response.json()}")
            logging.info(f"Success: {payload['attack_id']}")
        else:
            print(f"[-] API Status: {response.status_code}")
    except requests.exceptions.RequestException as e:
        print(f"[!] API Connection Failed: {e}")
        logging.error(f"Connection Failed: {e}")

def run_automated_sequence(session, target_ip, interval, dry_run=False):
    print(f"\n[=== Starting Automated Benchmark Sequence (Interval: {interval}s) ===]")
    for stage in ["1", "2", "3", "4"]:
        send_telemetry_trigger(session, stage, target_ip, dry_run)
        if stage != "4":
            time.sleep(interval)
    print("\n[=== Sequence Completed ===]")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AD-Range Modular MTTD Benchmark Controller")
    parser.add_argument("--target", default="192.168.100.10", help="Target IP address")
    parser.add_argument("--mode", choices=["single", "automated"], default="single")
    parser.add_argument("--stage", choices=["1", "2", "3", "4"])
    parser.add_argument("--interval", type=int, default=3)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    http_session = create_resilient_session()
    if args.mode == "automated":
        run_automated_sequence(http_session, args.target, args.interval, args.dry_run)
    elif args.stage:
        send_telemetry_trigger(http_session, args.stage, args.target, args.dry_run)
    else:
        choice = input("Select Stage (1-4): ").strip()
        send_telemetry_trigger(http_session, choice, args.target, args.dry_run)
