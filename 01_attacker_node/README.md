# AD-Range - Node 01 (Attacker & Telemetry Automation Node)

Modular Python telemetry probes and automated benchmark controller mapped to MITRE ATT&CK techniques for the AD-Range distributed cyber-range project (ITE5622).

## Quick Start
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python3 benchmark_controller.py --target 192.168.100.10 --mode automated --interval 3
```
