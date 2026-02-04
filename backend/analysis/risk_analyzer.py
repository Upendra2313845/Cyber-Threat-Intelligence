from config import CVSS_THRESHOLDS

def analyze_risk(cvss_score):
    if cvss_score is None:
        return "UNKNOWN"

    if cvss_score >= CVSS_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    elif cvss_score >= CVSS_THRESHOLDS["HIGH"]:
        return "HIGH"
    elif cvss_score >= CVSS_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    else:
        return "LOW"
