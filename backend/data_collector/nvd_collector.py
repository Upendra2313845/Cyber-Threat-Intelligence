import requests
from config import NVD_API_URL

def fetch_vulnerabilities(results_per_page=10):
    """
    Fetch vulnerabilities from NVD (CVE database)
    """
    params = {
        "resultsPerPage": results_per_page
    }

    response = requests.get(NVD_API_URL, params=params, timeout=20)
    response.raise_for_status()

    data = response.json()
    return data.get("vulnerabilities", [])
