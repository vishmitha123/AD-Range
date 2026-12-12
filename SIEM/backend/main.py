
from fastapi import FastAPI, Query
from pydantic import BaseModel, field_validator

from SIEM.database.db import (
    initialize_database,
    insert_event,
    get_all_events,
    get_total_events,
    insert_alert,
    get_all_alerts,
    get_total_alerts,
    get_dashboard_stats,
    get_events_over_time,
    get_events_by_source,
    get_events_by_computer,
    get_failed_logins_by_computer,
    get_failed_logins_over_time,
    get_sysmon_event_distribution
)

from SIEM.detection.rules import detect_event


app = FastAPI(
    title="AD-Range SIEM API",
    description="Security Information and Event Management API for AD-Range",
    version="1.0.0"
)


class EventCreate(BaseModel):
    timestamp: str
    computer: str | None = None
    event_id: int | None = None
    event_type: str | None = None
    severity: str | None = None
    source: str | None = None
    message: str | None = None
    raw_event: str | None = None

    # Events Validation
    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Timestamp cannot be empty")

        return value

    @field_validator("computer")
    @classmethod
    def validate_computer(cls, value):
        if value is None:
            return value

        value = value.strip()

        if not value:
            raise ValueError("Computer name cannot be empty")

        return value


@app.get("/")
def root():
    return {
        "message": "AD-Range SIEM API is running"
    }


@app.post("/event")
def create_event(event: EventCreate):
    event_data = event.model_dump()

    new_id = insert_event(event_data)

    event_data["id"] = new_id

    alerts = detect_event(event_data)

    for alert in alerts:
        insert_alert(alert)

    return {
        "message": "Security event inserted successfully",
        "event_id": new_id,
        "alerts": alerts
    }


# Read Security Events
@app.get("/events")
def read_events(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    computer: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    event_ids: list[int] | None = Query(default=None),
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    events = get_all_events(
        limit=limit,
        offset=offset,
        computer=computer,
        event_type=event_type,
        severity=severity,
        event_ids=event_ids,
        time_range=time_range
    )

    total = get_total_events(
        computer=computer,
        event_type=event_type,
        severity=severity,
        event_ids=event_ids,
        time_range=time_range
    )

    return {
        "total_events": total,
        "returned_events": len(events),
        "events": events
    }


# Read Security Alerts
@app.get("/alerts")
def read_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0)
):
    alerts = get_all_alerts(
        limit=limit,
        offset=offset
    )

    total = get_total_alerts()

    return {
        "total_alerts": total,
        "returned_alerts": len(alerts),
        "alerts": alerts
    }


# Get Dashboard Statistics
@app.get("/stats")
def read_dashboard_stats(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return get_dashboard_stats(time_range)


# Get Security Events Over Time
@app.get("/analytics/events-over-time")
def read_events_over_time(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "events_over_time": get_events_over_time(time_range)
    }


# Get Events Grouped by Source
@app.get("/analytics/events-by-source")
def read_events_by_source(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "events_by_source": get_events_by_source(time_range)
    }


# Get Events Grouped by Computer
@app.get("/analytics/events-by-computer")
def read_events_by_computer(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "events_by_computer": get_events_by_computer(time_range)
    }


# Get Failed Login Events Grouped by Computer
@app.get("/analytics/failed-logins-by-computer")
def read_failed_logins_by_computer(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "failed_logins_by_computer": get_failed_logins_by_computer(time_range)
    }


# Get Failed Login Events Over Time
@app.get("/analytics/failed-logins-over-time")
def read_failed_logins_over_time(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "failed_logins_over_time": get_failed_logins_over_time(time_range)
    }


# Get Sysmon Events Grouped by Event ID
@app.get("/analytics/sysmon-event-distribution")
def read_sysmon_event_distribution(
    time_range: str = Query(
        default="24h",
        pattern="^(1h|24h|7d|30d|all)$"
    )
):
    return {
        "time_range": time_range,
        "sysmon_event_distribution": get_sysmon_event_distribution(time_range)
    }
