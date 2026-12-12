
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
