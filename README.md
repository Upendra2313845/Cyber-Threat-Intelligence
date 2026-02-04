# Cyber Threat Intelligence Dashboard

## Overview
This project is a Cyber Threat Intelligence (CTI) Dashboard that collects
publicly available vulnerability data (CVE), analyzes risk using CVSS scores,
and displays alerts and statistics through a web dashboard.

## Features
- Global CVE data collection (NVD)
- CVSS-based risk classification (Low / Medium / High / Critical)
- Automated alert generation for critical threats
- Product-wise vulnerability filtering (Windows, Linux, Android, Chrome)
- Interactive dashboard with charts and alerts

## Tech Stack
- Backend: Python, Flask
- Database: MongoDB
- Frontend: HTML, CSS, JavaScript, Chart.js

## Architecture
Frontend → Flask APIs → Risk Analysis → MongoDB

## APIs
- `/api/collect` – Collect and analyze vulnerabilities
- `/api/alerts` – View alerts
- `/api/stats/risks` – Risk statistics
- `/api/vulnerabilities?product=windows` – Product-wise filtering

## How to Run
1. Start MongoDB
2. `pip install -r requirements.txt`
3. `python run.py`
4. Open frontend `index.html`

## Future Enhancements
- Scheduled data collection
- MITRE ATT&CK mapping
- Authentication and role-based access
