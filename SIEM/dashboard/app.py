
import streamlit as st
from pathlib import Path
import sys
import pandas as pd
import altair as alt

# Project Root Directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from SIEM.dashboard.components.api_client import (
    fetch_events,
    fetch_alerts,
    fetch_stats,
    fetch_events_over_time,
    fetch_events_by_source,
    fetch_events_by_computer,
    fetch_failed_logins_by_computer,
    fetch_failed_logins_over_time,
    fetch_sysmon_event_distribution
)

# Dashboard Logo Path
BASE_DIR = Path(__file__).resolve().parent
LOGO_PATH = BASE_DIR / "assets" / "siem_logo.png"

# Configure Dashboard
st.set_page_config(
    page_title="AD-Range SIEM Dashboard",
    page_icon=str(LOGO_PATH),
    layout="wide"
)

# Dashboard Header
col1, col2 = st.columns([1, 8])

with col1:
    st.image(str(LOGO_PATH), width=85)

with col2:
    st.title("AD-Range SIEM Dashboard")
    st.markdown(
        "Security Information and Event Management System"
    )

st.divider()

# Security Overview
st.subheader("Security Overview")
st.info("Welcome to the AD-Range SIEM Dashboard")

# Time Range Selector
time_range_options = {
    "Last 1 Hour": "1h",
    "Last 24 Hours": "24h",
    "Last 7 Days": "7d",
    "Last 30 Days": "30d",
    "All Time": "all"
}

selected_time_label = st.selectbox(
    "Select Analysis Period",
    options=list(time_range_options.keys()),
    index=1
)

time_range = time_range_options[selected_time_label]

# Event ID Categories
SECURITY_EVENT_IDS = [4624, 4625, 4688]
SYSMON_EVENT_IDS = [1, 3, 5, 11]

CLIENT_NAME = "AD-RANGE-CLIENT01.corp.local"
SERVER_NAME = "AD-RANGE-DC01.corp.local"

# Fetch Client Security Events
client_security_data = fetch_events(
    computer=CLIENT_NAME,
    event_ids=SECURITY_EVENT_IDS,
    time_range=time_range
)

# Fetch Client Sysmon Events
client_sysmon_data = fetch_events(
    computer=CLIENT_NAME,
    event_ids=SYSMON_EVENT_IDS,
    time_range=time_range
)

# Fetch Server Security Events
server_security_data = fetch_events(
    computer=SERVER_NAME,
    event_ids=SECURITY_EVENT_IDS,
    time_range=time_range
)

# Fetch Server Sysmon Events
server_sysmon_data = fetch_events(
    computer=SERVER_NAME,
    event_ids=SYSMON_EVENT_IDS,
    time_range=time_range
)

# Fetch Client Failed Login Events Separately
client_failed_login_data = fetch_events(
    computer=CLIENT_NAME,
    event_ids=[4625],
    time_range=time_range
)

# Fetch Server Failed Login Events Separately
server_failed_login_data = fetch_events(
    computer=SERVER_NAME,
    event_ids=[4625],
    time_range=time_range
)

# Fetch Alerts and Statistics
alerts_data = fetch_alerts()
stats_data = fetch_stats(time_range)
events_over_time_data = fetch_events_over_time(time_range)
events_by_source_data = fetch_events_by_source(time_range)
events_by_computer_data = fetch_events_by_computer(time_range)
failed_logins_by_computer_data = fetch_failed_logins_by_computer(time_range)
failed_logins_over_time_data = fetch_failed_logins_over_time(time_range)
sysmon_event_distribution_data = fetch_sysmon_event_distribution(time_range)

# Extract Events
client_security_events = client_security_data["events"]
client_sysmon_events = client_sysmon_data["events"]

server_security_events = server_security_data["events"]
server_sysmon_events = server_sysmon_data["events"]

client_failed_login_events = client_failed_login_data["events"]
server_failed_login_events = server_failed_login_data["events"]

alerts = alerts_data["alerts"]
events_over_time = events_over_time_data["events_over_time"]

# Events by Severity
st.subheader("Events by Severity")

severity_counts = stats_data["severity_counts"]

if severity_counts:
    severity_df = pd.DataFrame(
        list(severity_counts.items()),
        columns=["Severity", "Event Count"]
    ).set_index("Severity")

    st.bar_chart(severity_df)
else:
    st.info("No security event severity data available.")

# Security Events Over Time Chart
st.subheader("Security Events Over Time")

if events_over_time:
    events_time_df = pd.DataFrame(events_over_time)

    # Convert UTC timestamps to Sri Lankan local time
    events_time_df["time_period"] = pd.to_datetime(
        events_time_df["time_period"]
    ) + pd.Timedelta(hours=5, minutes=30)

    # Create interactive time-series chart
    events_chart = alt.Chart(events_time_df).mark_line(
        point=True,
        strokeWidth=3
    ).encode(
        x=alt.X(
            "time_period:T",
            title="Time",
            axis=alt.Axis(
                format="%H:00",
                labelAngle=0,
                tickCount=24
            )
        ),
        y=alt.Y(
            "total_events:Q",
            title="Total Events"
        ),
        tooltip=[
            alt.Tooltip(
                "time_period:T",
                title="Time",
                format="%Y-%m-%d %H:%M"
            ),
            alt.Tooltip(
                "total_events:Q",
                title="Total Events"
            )
        ]
    ).properties(
        height=350
    )

    st.altair_chart(events_chart, use_container_width=True)

else:
    st.info("No security event data available for the selected period.")


# Events by Source Chart
st.subheader("Events by Source")

events_by_source = events_by_source_data["events_by_source"]

if events_by_source:
    source_df = pd.DataFrame(events_by_source)

    source_chart = alt.Chart(source_df).mark_bar(
        cornerRadiusEnd=5
    ).encode(
        x=alt.X(
            "total_events:Q",
            title="Total Events"
        ),
        y=alt.Y(
            "source:N",
            title="Event Source",
            sort="-x"
        ),
        tooltip=[
            alt.Tooltip("source:N", title="Source"),
            alt.Tooltip("total_events:Q", title="Total Events")
        ]
    ).properties(
        height=250
    )

    st.altair_chart(source_chart, use_container_width=True)

else:
    st.info("No event source data available for the selected period.")


# Events by Computer Chart
st.subheader("Events by Computer")

events_by_computer = events_by_computer_data["events_by_computer"]

if events_by_computer:
    computer_df = pd.DataFrame(events_by_computer)

    computer_chart = alt.Chart(computer_df).mark_bar(
        cornerRadiusEnd=5
    ).encode(
        x=alt.X(
            "total_events:Q",
            title="Total Events"
        ),
        y=alt.Y(
            "computer:N",
            title="Computer",
            sort="-x"
        ),
        tooltip=[
            alt.Tooltip("computer:N", title="Computer"),
            alt.Tooltip("total_events:Q", title="Total Events")
        ]
    ).properties(
        height=250
    )

    st.altair_chart(computer_chart, use_container_width=True)

else:
    st.info("No computer event data available for the selected period.")


# Failed Login Analysis Chart
st.subheader("Failed Login Analysis")

failed_logins_over_time = failed_logins_over_time_data[
    "failed_logins_over_time"
]

if failed_logins_over_time:
    failed_login_df = pd.DataFrame(failed_logins_over_time)

    # Convert UTC timestamps to Sri Lankan local time
    failed_login_df["time_period"] = (
        pd.to_datetime(failed_login_df["time_period"])
        + pd.Timedelta(hours=5, minutes=30)
    )

    failed_login_chart = alt.Chart(failed_login_df).mark_line(
        point=True,
        strokeWidth=2
    ).encode(
        x=alt.X(
            "time_period:T",
            title="Time",
            axis=alt.Axis(
                format="%H:00",
                labelAngle=0
            )
        ),
        y=alt.Y(
            "failed_logins:Q",
            title="Failed Login Count"
        ),
        color=alt.Color(
            "computer:N",
            title="Computer",
            legend=alt.Legend(
                orient="top",
                direction="horizontal",
                columns=4,
                columnPadding=35,
                rowPadding=12,
                labelLimit=300
            )
        ),
        tooltip=[
            alt.Tooltip("time_period:T", title="Time"),
            alt.Tooltip("computer:N", title="Computer"),
            alt.Tooltip("failed_logins:Q", title="Failed Logins")
        ]
    ).properties(
        height=350
    )

    st.altair_chart(
        failed_login_chart,
        use_container_width=True
    )

else:
    st.info("No failed login data available for the selected period.")

# Sysmon Event Distribution Chart
st.subheader("Sysmon Event Distribution")

sysmon_event_distribution = sysmon_event_distribution_data[
    "sysmon_event_distribution"
]

if sysmon_event_distribution:
    sysmon_df = pd.DataFrame(sysmon_event_distribution)

    sysmon_chart = alt.Chart(sysmon_df).mark_bar().encode(
        x=alt.X(
            "total_events:Q",
            title="Total Events"
        ),
        y=alt.Y(
            "event_id:N",
            title="Sysmon Event ID",
            sort="-x"
        ),
        tooltip=[
            alt.Tooltip("event_id:N", title="Event ID"),
            alt.Tooltip("total_events:Q", title="Total Events")
        ]
    ).properties(height=300)

    st.altair_chart(sysmon_chart, use_container_width=True)
else:
    st.info("No Sysmon event data available for the selected period.")

    

# Security Metrics
st.subheader("Security Metrics")

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric(
        "Total Events",
        stats_data["total_events"]
    )

with col2:
    st.metric(
        "Total Alerts",
        stats_data["total_alerts"]
    )

with col3:
    st.metric(
        "High Severity",
        stats_data["high_severity"]
    )

with col4:
    st.metric(
        "Failed Logins",
        stats_data["failed_logins"]
    )

st.divider()

# Client Windows Security Events
st.subheader("Client Windows Security Events")

st.dataframe(
    client_security_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Client Sysmon Events
st.subheader("Client Sysmon Events")

st.dataframe(
    client_sysmon_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Server Windows Security Events
st.subheader("Server Windows Security Events")

st.dataframe(
    server_security_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Client Failed Login Events
st.subheader("Client Failed Login Events")

st.dataframe(
    client_failed_login_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Server Failed Login Events
st.subheader("Server Failed Login Events")

st.dataframe(
    server_failed_login_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Server Sysmon Events
st.subheader("Server Sysmon Events")

st.dataframe(
    server_sysmon_events,
    use_container_width=True,
    hide_index=True
)

st.divider()

# Recent Security Alerts
st.subheader("Recent Security Alerts")

st.dataframe(
    alerts,
    use_container_width=True,
    hide_index=True
)
