from fastapi import FastAPI, Query
from pydantic import BaseModel
from SIEM.database.db import initialize_database, insert_event, get_all_events, get_total_events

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


@app.get("/")
def root():
    return {
        "message": "AD-Range SIEM API is running"
    }

@app.post("/event")
def create_event(event: EventCreate):
    event_data = event.model_dump()

    new_id = insert_event(event_data)

    return {
        "message": "Security event inserted successfully",
        "event_id": new_id
    }

# Get Endpoint

@app.get("/events")
def read_events(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0)
):
    events = get_all_events(limit, offset)
    total = get_total_events()

    return {
        "total_events": total,
        "returned_events": len(events),
        "events": events
    }
