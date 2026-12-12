import os
import time
import json

SUBNET = "192.168.100."
ACTIVE_HOSTS = []

def ping_sweep():
    print("[*] Starting Network Ping Sweep (MITRE ATTACK: T1046)...")
    start_time = time.time()

    for i in range(1,21):
        ip = SUBNET + str(i)
        
        response =os.system(f"ping -c 1 -w 1 {ip} > /dev/null 2>&1")

        if response ==0:
            print (f"[+] Host Available: {ip}")
            ACTIVE_HOSTS.append(ip)
        else:
            print(f"[-] Host Down: {ip}")
    end_time = time.time()

    result_data ={
        "attack_id": "RECONE-01",
        "technique_id": "T1046",
        "active_hosts": ACTIVE_HOSTS,
        "execution_time_seconds": round(end_time- start_time, 2),
        "trigger_timestamp": start_time

    }

    print("\n[+] Reconnaissance Complete!")
    print(json.dumps(result_data, indent=4))

if __name__=="__main__":
    ping_sweep()













        
