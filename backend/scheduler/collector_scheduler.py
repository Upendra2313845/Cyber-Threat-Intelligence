from apscheduler.schedulers.background import BackgroundScheduler
from datetime import datetime
from data_collector.nvd_collector import fetch_vulnerabilities
from data_processing.cleaner import clean_vulnerability
from analysis.risk_analyzer import analyze_risk
from alerts.alert_manager import generate_alert
from database.db import vulnerabilities_col, alerts_col

def daily_cve_collection():
    print(f"[Scheduler] CVE collection started at {datetime.now()}")

    raw_cves = fetch_vulnerabilities()

    inserted = 0

    for cve in raw_cves:
        if vulnerabilities_col.find_one({"cve_id": cve["cve_id"]}):
            continue

        clean_cve = clean_vulnerability(cve)
        risk = analyze_risk(clean_cve["cvss_score"])
        clean_cve["risk_level"] = risk

        vulnerabilities_col.insert_one(clean_cve)
        inserted += 1

        if risk == "HIGH":
            generate_alert(clean_cve)

    print(f"[Scheduler] Inserted {inserted} new CVEs")

def start_scheduler():
    scheduler = BackgroundScheduler()
    scheduler.add_job(
        daily_cve_collection,
        trigger="cron",
        hour=2,      # runs daily at 2 AM
        minute=0
    )
    scheduler.start()
