import requests
from config import NVD_API_URL

def fetch_vulnerabilities(results_per_page=50, pages=3):
    headers = {"User-Agent": "CyberThreatIntelDashboard"}
    all_vulns = []

    for page in range(pages):
        params = {
            "resultsPerPage": results_per_page,
            "startIndex": page * results_per_page
        }

        response = requests.get(
            NVD_API_URL,
            params=params,
            headers=headers,
            timeout=30
        )

        response.raise_for_status()
        all_vulns.extend(response.json().get("vulnerabilities", []))

    return all_vulns
