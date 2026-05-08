# 🛡️ Real-Time SOC Threat Detection System

An advanced Python-based Security Operations Center (SOC) simulation project designed to monitor logs in real time, detect suspicious activities, classify security threats, and generate actionable alerts automatically.

This project demonstrates practical applications of:

* Cybersecurity Monitoring
* Threat Detection Engineering
* Security Analytics
* Real-Time Log Monitoring
* Automation with Python
* SOC Workflows & Incident Detection

---

# 🚀 Features

## ✅ Real-Time Log Monitoring

- Real-time log monitoring using Watchdog
- Automatic threat detection & alert generation
- Duplicate alert prevention
- JSON-based alert storage
- Automatically analyzes newly updated data.

## ✅ Threat Detection Engine

Detects multiple types of suspicious behavior including:

* Brute force attacks
* Malware activity
* Suspicious login behavior
* Potential data exfiltration
* Geographic risk anomalies

## ✅ Risk Scoring System

Each event is analyzed and assigned a risk score that determines severity:

* LOW
* MEDIUM
* HIGH
* CRITICAL

## ✅ Automated Alert Generation

High-risk and critical events are automatically flagged and exported into alert reports.

## ✅ SOC Workflow Simulation

Simulates real Security Operations Center processes:

* Monitoring
* Detection
* Threat Analysis
* Incident Alerting

---

# 🧠 Detection Logic

## 🚨 Brute Force Detection

Detects repeated failed login attempts from the same IP address.

```python
if failed_attempts >= 4:
    severity = "HIGH"
```

---

## 🚨 Malware Detection

Flags malware-related events immediately as critical threats.

```python
if event_type == "Malware Alert":
    severity = "CRITICAL"
```

---

## 🚨 Data Exfiltration Detection

Detects unusually large data transfers that may indicate insider threats or unauthorized extraction.

```python
if bytes_transferred > 5000000:
    severity = "HIGH"
```

---

## 🚨 Geographic Risk Detection

Flags logins originating from predefined high-risk locations.

---

# 📂 Project Structure

```bash
soc-threat-detection/
│
├── logs.json
├── detector.py
├── alerts.csv
├── requirements.txt
└── README.md
```

---

# 📦 Installation

## 1️⃣ Clone Repository

```bash
git clone https://github.com/ronaega/simple-python-soc-log-analyzer.git
cd simple-python-soc-log-analyzer
```

---

## 2️⃣ Install Dependencies

```bash
pip install -r requirements.txt
```

---

# ▶️ Usage

Run the monitoring system:

```bash
python detector.py
```

The system will:

* Monitor logs continuously
* Detect suspicious activity
* Generate alerts automatically
* Export alerts into `alerts.csv`

---

# 🚨 Alert Management

Detected threats are automatically:

- Classified by severity
- Saved into alerts.json
- Formatted in structured JSON
- Filtered to avoid duplicate alerts

Example Alert Output

```json
{
    "timestamp": "2026-05-01 10:09:33",
    "ip_address": "192.168.1.66",
    "user": "user7",
    "severity": "CRITICAL",
    "alert_reason": "Malware activity detected;"
}
```

---

# 📈 Technologies Used

| Technology | Purpose                    |
| ---------- | -------------------------- |
| Python     | Core detection engine      |
| Pandas     | Log processing & analytics |
| Watchdog   | Real-time monitoring       |
| JSON       | Structured alert storage   |


---

# 🔍 Example Security Scenarios

This project can simulate:

* SOC monitoring workflows
* Threat detection pipelines
* Security incident analysis
* Brute force attacks
* Malware detection
* Insider threat behavior
* Suspicious authentication activity

---

# 🛠️ Future Improvements

Planned upgrades include:

* AI-generated threat explanations
* Telegram/Discord/email alerts
* SIEM integration
* Dashboard visualization
* Real-time streaming logs
* Machine learning anomaly detection

---

# 🎯 Learning Outcomes

Through this project, I strengthened practical skills in:

* Cybersecurity operations
* Detection engineering
* Security analytics
* Python automation
* Real-time monitoring systems
* Incident detection workflows

---

# 👨‍💻 Author

## Rona Ega Kharisma

Mathematics student focused on:

* AI Agents & Automation
* Cybersecurity (SOC)
* Data Analytics
* Threat Detection Systems

LinkedIn:
[https://www.linkedin.com/in/ronaega/](https://www.linkedin.com/in/ronaega/)

---

# ⭐ Project Purpose

This project was built to demonstrate practical SOC-oriented cybersecurity skills through automation, analytics, and real-time threat detection.

It is intended for educational, portfolio, and research purposes.
