
import sqlite3
from pathlib import Path


# Database file location
BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "SIEM" / "database" / "siem.db"


# Get database connection
def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


# Create database table
def initialize_database():
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            computer TEXT,
            event_id INTEGER,
            event_type TEXT,
            severity TEXT,
            source TEXT,
            message TEXT,
            raw_event TEXT
        )
    """)

    connection.commit()
    connection.close()


# Insert security event
def insert_event(event):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO security_events (
            timestamp,
            computer,
            event_id,
            event_type,
            severity,
            source,
            message,
            raw_event
        )
        VALUES (
            :timestamp,
            :computer,
            :event_id,
            :event_type,
            :severity,
            :source,
            :message,
            :raw_event
        )
    """, event)

    connection.commit()

    event_id = cursor.lastrowid

    connection.close()

    return event_id



# Get Database Security Events Records
def get_all_events(limit=100, offset=0):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM security_events
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """, (limit, offset))

    rows = cursor.fetchall()

    connection.close()

    return [dict(row) for row in rows]



# Get Total Number of Security Events
def get_total_events():
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*) FROM security_events
    """)

    total = cursor.fetchone()[0]

    connection.close()

    return total