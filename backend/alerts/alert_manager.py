def generate_alert(vulnerability):
    if vulnerability["risk_level"] in ["CRITICAL", "HIGH"]:
        return {
            "cve_id": vulnerability["cve_id"],
            "risk": vulnerability["risk_level"],
            "message": f"⚠️ {vulnerability['risk_level']} risk vulnerability detected!"
        }
    return None
