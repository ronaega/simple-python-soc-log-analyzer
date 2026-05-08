import pandas as pd
import time
import json
import os

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

LOG_FILE = "logs.json"
ALERT_FILE = "alerts.json"

# ---------------------------------------------------
# Detection Function
# ---------------------------------------------------

def analyze_logs():

    print("\n🔍 Monitoring logs for threats...\n")

    # Load logs
    df = pd.read_json(LOG_FILE)

    # Convert timestamp
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    # Initialize columns
    df["risk_score"] = 0
    df["alert_reason"] = ""

    # ---------------------------------------------------
    # Rule 1: Brute Force Detection
    # ---------------------------------------------------

    failed_logins = (
        df[df["status"] == "Failed"]
        .groupby("ip_address")
        .size()
    )

    for ip, count in failed_logins.items():

        if count >= 4:

            df.loc[
                df["ip_address"] == ip,
                "risk_score"
            ] += 5

            df.loc[
                df["ip_address"] == ip,
                "alert_reason"
            ] += "Brute force attack detected; "

    # ---------------------------------------------------
    # Rule 2: Suspicious Activity
    # ---------------------------------------------------

    suspicious = df["event_type"] == "Suspicious Activity"

    df.loc[suspicious, "risk_score"] += 5

    df.loc[
        suspicious,
        "alert_reason"
    ] += "Suspicious activity detected; "

    # ---------------------------------------------------
    # Rule 3: Malware Detection
    # ---------------------------------------------------

    malware = df["event_type"] == "Malware Alert"

    df.loc[malware, "risk_score"] += 8

    df.loc[
        malware,
        "alert_reason"
    ] += "Malware activity detected; "

    # ---------------------------------------------------
    # Rule 4: Data Exfiltration Detection
    # ---------------------------------------------------

    large_transfer = df["bytes_transferred"] > 5000000

    df.loc[large_transfer, "risk_score"] += 6

    df.loc[
        large_transfer,
        "alert_reason"
    ] += "Possible data exfiltration; "

    # ---------------------------------------------------
    # Rule 5: Geographic Risk
    # ---------------------------------------------------

    high_risk_countries = [
        "Russia",
        "China",
        "North Korea"
    ]

    geo_risk = df["location"].isin(high_risk_countries)

    df.loc[geo_risk, "risk_score"] += 3

    df.loc[
        geo_risk,
        "alert_reason"
    ] += "High-risk geographic access; "

    # ---------------------------------------------------
    # Severity Classification
    # ---------------------------------------------------

    def classify_severity(score):

        if score >= 10:
            return "CRITICAL"

        elif score >= 7:
            return "HIGH"

        elif score >= 4:
            return "MEDIUM"

        else:
            return "LOW"

    df["severity"] = df["risk_score"].apply(
        classify_severity
    )

    # ---------------------------------------------------
    # Filter Important Alerts
    # ---------------------------------------------------

    alerts = df[
        df["severity"].isin(
            ["HIGH", "CRITICAL"]
        )
    ]

    # ---------------------------------------------------
    # Convert alerts to JSON format
    # ---------------------------------------------------

    alerts_data = alerts.to_dict(
        orient="records"
    )

    # ---------------------------------------------------
    # Load Existing Alerts
    # ---------------------------------------------------

    if os.path.exists(ALERT_FILE):

        try:
            with open(ALERT_FILE, "r") as f:
                existing_alerts = json.load(f)

        except json.JSONDecodeError:
            existing_alerts = []

    else:
        existing_alerts = []

    # ---------------------------------------------------
    # Avoid Duplicate Alerts
    # ---------------------------------------------------

    existing_keys = {
        (
            alert["timestamp"],
            alert["ip_address"],
            alert["event_type"]
        )
        for alert in existing_alerts
    }

    new_alerts = []

    for alert in alerts_data:

        key = (
            str(alert["timestamp"]),
            alert["ip_address"],
            alert["event_type"]
        )

        if key not in existing_keys:
            new_alerts.append(alert)

    # ---------------------------------------------------
    # Append New Alerts
    # ---------------------------------------------------

    if new_alerts:

        existing_alerts.extend(new_alerts)

        with open(ALERT_FILE, "w") as f:

            json.dump(
                existing_alerts,
                f,
                indent=4,
                default=str
            )

        print("🚨 SOC ALERTS DETECTED 🚨\n")

        for row in new_alerts:

            print(f"""
Timestamp : {row['timestamp']}
IP        : {row['ip_address']}
User      : {row['user']}
Severity  : {row['severity']}
Reason    : {row['alert_reason']}
""")

    else:

        print("✅ No new high-risk alerts detected.")

# ---------------------------------------------------
# File Monitoring
# ---------------------------------------------------

class LogHandler(FileSystemEventHandler):

    def on_modified(self, event):

        if event.src_path.endswith(LOG_FILE):

            print("\n📡 New log activity detected...\n")

            time.sleep(1)

            analyze_logs()

# ---------------------------------------------------
# Start Monitoring
# ---------------------------------------------------

if __name__ == "__main__":

    print("🛡️ Real-Time SOC Monitoring Started...\n")

    # Initial scan
    analyze_logs()

    event_handler = LogHandler()

    observer = Observer()

    observer.schedule(
        event_handler,
        path=".",
        recursive=False
    )

    observer.start()

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        observer.stop()

        print("\n🛑 Monitoring stopped.")

    observer.join()