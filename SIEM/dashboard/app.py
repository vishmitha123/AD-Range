
import streamlit as st
from pathlib import Path
import sys
import pandas as pd

# Project Root Directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from SIEM.dashboard.components.api_client import (
    fetch_events,
    fetch_alerts,
    fetch_stats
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

# Extract Events
client_security_events = client_security_data["events"]
client_sysmon_events = client_sysmon_data["events"]

server_security_events = server_security_data["events"]
server_sysmon_events = server_sysmon_data["events"]

client_failed_login_events = client_failed_login_data["events"]
server_failed_login_events = server_failed_login_data["events"]

alerts = alerts_data["alerts"]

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
