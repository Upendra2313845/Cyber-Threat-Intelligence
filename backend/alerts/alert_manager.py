from datetime import datetime

def generate_alert(vulnerability):
    # Dashboard demo ke liye sab allow
    if vulnerability["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        return {
            "cve_id": vulnerability["cve_id"],
            "risk": vulnerability["risk_level"],
            "alert_date": ...
        }
    return None
