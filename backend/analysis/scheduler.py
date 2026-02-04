from apscheduler.schedulers.background import BackgroundScheduler
from data_collector.nvd_collector import fetch_vulnerabilities
from data_processing.cleaner import clean_vulnerability
from analysis.risk_analyzer import analyze_risk
from alerts.alert_manager import generate_alert
from database.db import vuln_collection, alert_collection

def collect_job():
    raw_data = fetch_vulnerabilities(20)

    for item in raw_data:
        clean = clean_vulnerability(item)
        clean["risk_level"] = analyze_risk(clean["cvss_score"])

        if vuln_collection.find_one({"cve_id": clean["cve_id"]}):
            continue

        vuln_collection.insert_one(clean)

        alert = generate_alert(clean)
        if alert:
            alert_collection.insert_one(alert)

def start_scheduler():
    scheduler = BackgroundScheduler()
    scheduler.add_job(collect_job, "interval", hours=6)
    scheduler.start()
