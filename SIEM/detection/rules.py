# AD-Range SIEM Detention Rules

def detect_event(event):
    alerts = []

    # Rule 01: Detect Failed Login Events
    if event.get("event_type") == "Failed Login":
        alerts.append({
            "rule_id": "AD-001",
            "rule_name": "Failed Login Detection",
            "severity": "High",
            "description": "Failed login activity detected",
            "event_id": event.get("id"),
            "computer": event.get("computer")
        })

    # Rule 02: Detect High Severity Events
    if event.get("severity") == "High":
        alerts.append({
            "rule_id": "AD-002",
            "rule_name": "High Severity Event Detection",
            "severity": "High",
            "description": "High severity security event detected",
            "event_id": event.get("id"),
            "computer": event.get("computer")

        })

    return alerts