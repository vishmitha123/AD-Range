from SIEM.detection.rules import detect_event


def test_failed_login_detection():
    event = {
        "id": 1,
        "event_type": "Failed Login",
        "severity": "High",
        "computer": "AD-SERVER"
    }

    alerts = detect_event(event)

    assert len(alerts) == 2
    assert alerts[0]["rule_id"] == "AD-001"
    assert alerts[1]["rule_id"] == "AD-002"


def test_successful_login_no_alert():
    event = {
        "id": 2,
        "event_type": "Successful Login",
        "severity": "Low",
        "computer": "WINDOWS-CLIENT"
    }

    alerts = detect_event(event)

    assert len(alerts) == 0