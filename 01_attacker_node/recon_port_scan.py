import nmap
import time
import json
import argparse

def run_port_scan(target_ip):
    print(f"[*] Starting Automated Port & Service Scan on {target_ip} (MITRE ATT&CK: T1046)...")
    
    # Initialize Nmap PortScanner
    nm = nmap.PortScanner()
    
    # Key Active Directory & Web Ports:
    # 53 (DNS), 80 (HTTP), 88 (Kerberos), 135 (RPC), 389 (LDAP), 445 (SMB), 3389 (RDP)
    target_ports = "53,80,88,135,389,445,3389"
    
    # Record high-resolution start timestamp for MTTD calculation
    start_time_sec = time.time()
    start_time_ns = time.time_ns()
    
    try:
        # -sV: Version detection | -T4: Faster execution | -Pn: Skip host discovery (useful over VPN)
        nm.scan(hosts=target_ip, ports=target_ports, arguments='-sV -T4 -Pn')
    except Exception as e:
        print(f"[!] Scan Error: {e}")
        return

    end_time_sec = time.time()
    open_ports_data = []

    # Parse scan results
    if target_ip in nm.all_hosts():
        for proto in nm[target_ip].all_protocols():
            ports = sorted(nm[target_ip][proto].keys())
            for port in ports:
                port_info = nm[target_ip][proto][port]
                state = port_info['state']
                service = port_info['name']
                version = port_info['version']
                
                print(f"    -> Port {port}/{proto} : {state.upper()} ({service} {version})")
                
                if state == 'open':
                    open_ports_data.append({
                        "port": port,
                        "protocol": proto,
                        "service": service,
                        "version": version
                    })
    else:
        print(f"[-] Target {target_ip} appears down or completely filtered by PfSense.")

    # Format standardized JSON payload for Member 3's SIEM API
    telemetry_payload = {
        "attack_id": "RECON-02",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "target_ip": target_ip,
        "trigger_timestamp": start_time_sec,
        "trigger_timestamp_ns": start_time_ns,
        "execution_duration_sec": round(end_time_sec - start_time_sec, 3),
        "open_ports_count": len(open_ports_data),
        "discovered_services": open_ports_data
    }

    print("\n[+] Scan Complete! Standardized JSON Output:")
    print(json.dumps(telemetry_payload, indent=4))

    # Save local copy for debugging/logging
    with open("last_recon_scan.json", "w") as f:
        json.dump(telemetry_payload, f, indent=4)

if __name__ == "__main__":
    # Setup CLI arguments so we can pass any target IP easily
    parser = argparse.ArgumentParser(description="AD-Range Automated Port Scanner (T1046)")
    parser.add_argument("--target", required=True, help="Target IP address (e.g., 192.168.100.10)")
    args = parser.parse_args()
    
    run_port_scan(args.target)
