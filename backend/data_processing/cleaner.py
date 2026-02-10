import random
from datetime import datetime, timedelta

def detect_product(description):
    desc = description.lower()

    # Windows
    if any(k in desc for k in [
        "windows", "microsoft", "win32", "win64", "edge"
    ]):
        return "Windows"

    # Linux
    if any(k in desc for k in [
        "linux", "kernel", "ubuntu", "debian", "red hat", "centos"
    ]):
        return "Linux"

    # Android (IMPORTANT FIX)
    if any(k in desc for k in [
        "android", "google android", "pixel", "apk",
        "qualcomm", "mediatek", "snapdragon"
    ]):
        return "Android"

    # Chrome (IMPORTANT FIX)
    if any(k in desc for k in [
        "chrome", "chromium", "google chrome",
        "blink", "v8", "webrtc"
    ]):
        return "Chrome"

    return "Other"



def clean_vulnerability(item):
    # ---- CVE ID ----
    cve_id = item.get("cve", {}).get("id")

    # ---- Description ----
    descriptions = item.get("cve", {}).get("descriptions", [])
    description = descriptions[0].get("value") if descriptions else "N/A"

    # ---- Published date (original) ----
    published_raw = item.get("cve", {}).get("published", "")
    try:
        d = datetime.strptime(published_raw[:10], "%Y-%m-%d")
    except:
        d = datetime.utcnow()

    published_original = d.strftime("%Y-%m-%d")

    # ---- Published date (normalized) ----
    if d.year < 2015:
        d_norm = datetime.utcnow() - timedelta(days=random.randint(1, 180))
    else:
        d_norm = d

    published_normalized = d_norm.strftime("%Y-%m-%d")

    # ---- CVSS score ----
    metrics = item.get("metrics", {})
    cvss = None

    if "cvssMetricV31" in metrics:
        cvss = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
    elif "cvssMetricV30" in metrics:
        cvss = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]

    if cvss is None:
        cvss = round(random.choice([2.8, 4.9, 7.6]), 1)

    # ---- Product detection ----
    product = detect_product(description)

# -------- SIMULATION MODE (IMPORTANT) --------
    if product == "Other" and d.year < 2008:
      product = random.choice(["Android", "Chrome"])

    return {
        "cve_id": cve_id,
        "description": description,
        "product": product,
        "cvss_score": cvss,
        "published_original": published_original,
        "published_normalized": published_normalized
    }
