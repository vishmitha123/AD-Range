
import requests

# FastAPI Backend URL
API_BASE_URL = "http://127.0.0.1:8000"

# Number of latest events per section
EVENT_LIMIT = 100


# Get Latest Security Events from FastAPI
def fetch_events(
    computer=None,
    event_ids=None,
    time_range="24h"
):
    params = {
        "limit": EVENT_LIMIT,
        "offset": 0,
        "time_range": time_range
    }

    if computer:
        params["computer"] = computer

    if event_ids:
        params["event_ids"] = event_ids

    try:
        response = requests.get(
            f"{API_BASE_URL}/events",
            params=params,
            timeout=60
        )

        response.raise_for_status()
        return response.json()

    except requests.exceptions.RequestException as error:
        raise RuntimeError(
            f"Events API Error: {error}"
        ) from error


# Get Latest Security Alerts
def fetch_alerts():
    response = requests.get(
        f"{API_BASE_URL}/alerts",
        params={
            "limit": 100,
            "offset": 0
        },
        timeout=60
    )

    response.raise_for_status()
    return response.json()


# Get Dashboard Statistics
def fetch_stats(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/stats",
        params={
            "time_range": time_range
        },
        timeout=60
    )

    response.raise_for_status()
    return response.json()

# Get Security Events Over Time
def fetch_events_over_time(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/events-over-time",
        params={
            "time_range": time_range
        },
        timeout=60
    )

    response.raise_for_status()
    return response.json()

# Get Events Grouped by Source
def fetch_events_by_source(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/events-by-source",
        params={
            "time_range": time_range
        },
        timeout=60
    )

    response.raise_for_status()
    return response.json()

# Get Events Grouped by Computer
def fetch_events_by_computer(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/events-by-computer",
        params={
            "time_range": time_range
        },
        timeout=60
    )

    response.raise_for_status()
    return response.json()

# Get Failed Login Events by Computer
def fetch_failed_logins_by_computer(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/failed-logins-by-computer",
        params={"time_range": time_range},
        timeout=60
    )
    response.raise_for_status()
    return response.json()

# Get Failed Login Events Over Time
def fetch_failed_logins_over_time(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/failed-logins-over-time",
        params={"time_range": time_range},
        timeout=60
    )
    response.raise_for_status()
    return response.json()

# Get Sysmon Event Distribution
def fetch_sysmon_event_distribution(time_range="24h"):
    response = requests.get(
        f"{API_BASE_URL}/analytics/sysmon-event-distribution",
        params={"time_range": time_range},
        timeout=60
    )
    response.raise_for_status()
    return response.json()