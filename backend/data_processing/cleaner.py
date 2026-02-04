def clean_vulnerability(raw_vuln):
    cve = raw_vuln.get("cve", {})
    metrics = cve.get("metrics", {})

    cvss_score = None
    severity = "UNKNOWN"

    if "cvssMetricV31" in metrics:
        cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        severity = metrics["cvssMetricV31"][0]["cvssData"]["baseSeverity"]

    return {
        "cve_id": cve.get("id"),
        "description": cve.get("descriptions", [{}])[0].get("value"),
        "cvss_score": cvss_score,
        "severity": severity,
        "published": cve.get("published")
    }
