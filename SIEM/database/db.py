
import sqlite3
from pathlib import Path


# Database file location
BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "SIEM" / "database" / "siem.db"


# Supported dashboard time ranges
TIME_RANGE_MODIFIERS = {
    "1h": "-1 hour",
    "24h": "-24 hours",
    "7d": "-7 days",
    "30d": "-30 days",
    "all": None
}


# Get database connection
def get_connection():
    connection = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")

    return connection


# Build time-range condition
def get_time_condition(time_range):
    if time_range not in TIME_RANGE_MODIFIERS:
        raise ValueError("Invalid time range selected")

    modifier = TIME_RANGE_MODIFIERS[time_range]

    if modifier is None:
        return None, []

    return "datetime(timestamp) >= datetime('now', ?)", [modifier]


# Create database tables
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

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            event_id INTEGER,
            computer TEXT
        )
    """)

    connection.commit()
    connection.close()


# Insert security event
def insert_event(event):
    connection = get_connection()
    cursor = connection.cursor()

    try:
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
        return cursor.lastrowid

    finally:
        connection.close()


# Insert security alert
def insert_alert(alert):
    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT INTO security_alerts (
                rule_id,
                rule_name,
                severity,
                description,
                event_id,
                computer
            )
            VALUES (
                :rule_id,
                :rule_name,
                :severity,
                :description,
                :event_id,
                :computer
            )
        """, alert)

        connection.commit()
        return cursor.lastrowid

    finally:
        connection.close()


# Get all security alerts
def get_all_alerts(limit=100, offset=0):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM security_alerts
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """, (limit, offset))

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()


# Get total number of security alerts
def get_total_alerts():
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM security_alerts")
        return cursor.fetchone()[0]

    finally:
        connection.close()


# Get Database Security Events Records with Filters
def get_all_events(
    limit=100,
    offset=0,
    computer=None,
    event_type=None,
    severity=None,
    event_ids=None,
    time_range="24h"
):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        query = "SELECT * FROM security_events"
        conditions = []
        values = []

        if computer:
            conditions.append("computer = ?")
            values.append(computer)

        if event_type:
            conditions.append("event_type = ?")
            values.append(event_type)

        if severity:
            conditions.append("severity = ?")
            values.append(severity)

        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            conditions.append(f"event_id IN ({placeholders})")
            values.extend(event_ids)

        time_condition, time_values = get_time_condition(time_range)

        if time_condition:
            conditions.append(time_condition)
            values.extend(time_values)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY datetime(timestamp) DESC, id DESC LIMIT ? OFFSET ?"
        values.extend([limit, offset])

        cursor.execute(query, values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()


# Get Total Number of Security Events
def get_total_events(
    computer=None,
    event_type=None,
    severity=None,
    event_ids=None,
    time_range="24h"
):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        query = "SELECT COUNT(*) FROM security_events"
        conditions = []
        values = []

        if computer:
            conditions.append("computer = ?")
            values.append(computer)

        if event_type:
            conditions.append("event_type = ?")
            values.append(event_type)

        if severity:
            conditions.append("severity = ?")
            values.append(severity)

        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            conditions.append(f"event_id IN ({placeholders})")
            values.extend(event_ids)

        time_condition, time_values = get_time_condition(time_range)

        if time_condition:
            conditions.append(time_condition)
            values.extend(time_values)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        cursor.execute(query, values)

        return cursor.fetchone()[0]

    finally:
        connection.close()


# Get Security Dashboard Statistics
def get_dashboard_stats(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        where_clause = ""
        if time_condition:
            where_clause = " WHERE " + time_condition

        # Main dashboard statistics
        stats_query = """
            SELECT
                COUNT(*) AS total_events,
                COALESCE(
                    SUM(
                        CASE
                            WHEN UPPER(TRIM(severity)) = 'HIGH' THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS high_severity,
                COALESCE(
                    SUM(CASE WHEN event_id = 4625 THEN 1 ELSE 0 END), 0
                ) AS failed_logins
            FROM security_events
        """ + where_clause

        cursor.execute(stats_query, time_values)
        result = cursor.fetchone()

        # Alerts related to events in selected time range
        if time_condition:
            cursor.execute("""
                SELECT COUNT(*)
                FROM security_alerts AS a
                INNER JOIN security_events AS e
                    ON e.id = a.event_id
                WHERE datetime(e.timestamp) >= datetime('now', ?)
            """, time_values)
        else:
            cursor.execute("""
                SELECT COUNT(*) FROM security_alerts
            """)

        total_alerts = cursor.fetchone()[0]

        # Events grouped by severity
        severity_query = """
            SELECT
                COALESCE(UPPER(TRIM(severity)), 'UNKNOWN') AS severity,
                COUNT(*) AS total
            FROM security_events
        """ + where_clause + """
            GROUP BY COALESCE(UPPER(TRIM(severity)), 'UNKNOWN')
        """

        cursor.execute(severity_query, time_values)

        severity_counts = {
            row["severity"]: row["total"]
            for row in cursor.fetchall()
        }

        return {
            "total_events": result["total_events"],
            "total_alerts": total_alerts,
            "high_severity": result["high_severity"],
            "failed_logins": result["failed_logins"],
            "severity_counts": severity_counts
        }

    finally:
        connection.close()

# Get Security Events Over Time
def get_events_over_time(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Validate selected time range
        get_time_condition(time_range)

        modifier = TIME_RANGE_MODIFIERS[time_range]

        if modifier is None:
            return []

        # Select hourly or daily intervals
        if time_range in ("1h", "24h"):
            interval = "1 hour"
        else:
            interval = "1 day"

        # Generate continuous time intervals, including empty periods
        query = """
            WITH RECURSIVE time_slots(slot_start) AS (
                SELECT datetime('now', ?)

                UNION ALL

                SELECT datetime(slot_start, '+' || ?)
                FROM time_slots
                WHERE datetime(slot_start, '+' || ?) < datetime('now')
            )
            SELECT
                strftime('%Y-%m-%d %H:%M', slot_start) AS time_period,
                (
                    SELECT COUNT(*)
                    FROM security_events
                    WHERE datetime(timestamp) >= slot_start
                    AND datetime(timestamp) < datetime(slot_start, '+' || ?)
                    AND datetime(timestamp) <= datetime('now')
                ) AS total_events
            FROM time_slots
            WHERE slot_start < datetime('now')
            ORDER BY slot_start ASC
        """

        cursor.execute(
            query,
            (modifier, interval, interval, interval)
        )

        return [
            dict(row)
            for row in cursor.fetchall()
        ]

    finally:
        connection.close()

# Get Events Grouped by Source
def get_events_by_source(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        query = """
            SELECT
                COALESCE(NULLIF(TRIM(source), ''), 'Unknown') AS source,
                COUNT(*) AS total_events
            FROM security_events
        """

        if time_condition:
            query += " WHERE " + time_condition

        query += """
            GROUP BY source
            ORDER BY total_events DESC
        """

        cursor.execute(query, time_values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

# Get Events Grouped by Computer
def get_events_by_computer(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        query = """
            SELECT
                COALESCE(NULLIF(TRIM(computer), ''), 'Unknown') AS computer,
                COUNT(*) AS total_events
            FROM security_events
        """

        if time_condition:
            query += " WHERE " + time_condition

        query += """
            GROUP BY computer
            ORDER BY total_events DESC
        """

        cursor.execute(query, time_values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

# Get Failed Login Events Grouped by Computer
def get_failed_logins_by_computer(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        query = """
            SELECT
                COALESCE(NULLIF(TRIM(computer), ''), 'Unknown') AS computer,
                COUNT(*) AS failed_logins
            FROM security_events
            WHERE event_id = 4625
        """

        if time_condition:
            query += " AND " + time_condition

        query += """
            GROUP BY computer
            ORDER BY failed_logins DESC
        """

        cursor.execute(query, time_values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

# Get Failed Login Events Over Time by Computer
def get_failed_logins_over_time(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        query = """
            SELECT
                strftime('%Y-%m-%d %H:00', datetime(timestamp)) AS time_period,
                COALESCE(NULLIF(TRIM(computer), ''), 'Unknown') AS computer,
                COUNT(*) AS failed_logins
            FROM security_events
            WHERE event_id = 4625
        """

        if time_condition:
            query += " AND " + time_condition

        query += """
            GROUP BY time_period, computer
            ORDER BY time_period ASC
        """

        cursor.execute(query, time_values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

        # Get Sysmon Events Grouped by Event ID
def get_sysmon_event_distribution(time_range="24h"):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        time_condition, time_values = get_time_condition(time_range)

        query = """
            SELECT
                event_id,
                COUNT(*) AS total_events
            FROM security_events
            WHERE source = 'Microsoft-Windows-Sysmon'
        """

        if time_condition:
            query += " AND " + time_condition

        query += """
            GROUP BY event_id
            ORDER BY total_events DESC
        """

        cursor.execute(query, time_values)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()