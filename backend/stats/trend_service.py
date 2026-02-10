from flask import jsonify
from datetime import datetime, timedelta
from database.db import vulnerabilities_col, alerts_col


# =================================================
# High-Risk CVE Trend (Last 30 Days)
# =================================================
def high_risk_trend():
    pipeline = [
        {"$match": {"risk_level": "HIGH"}},
        {
            "$group": {
                "_id": "$published_normalized",
                "count": {"$sum": 1}
            }
        },
        {"$sort": {"_id": 1}},
        {"$limit": 30}
    ]

    result = list(vulnerabilities_col.aggregate(pipeline))

    return jsonify({
        "dates": [r["_id"] for r in result],
        "counts": [r["count"] for r in result]
    })


# =================================================
# Total CVE Trend (Month-wise)
# =================================================
def total_cve_trend():
    pipeline = [
        {
            "$group": {
                "_id": {"$substr": ["$published_normalized", 0, 7]},
                "count": {"$sum": 1}
            }
        },
        {"$sort": {"_id": 1}}
    ]

    result = list(vulnerabilities_col.aggregate(pipeline))

    return jsonify({
        "months": [r["_id"] for r in result],
        "counts": [r["count"] for r in result]
    })


# =================================================
# Alerts Trend (Day-wise, ZERO-FILLED)
# =================================================
def alert_trend():
    today = datetime.utcnow().date()
    dates = [
        (today - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(29, -1, -1)
    ]

    pipeline = [
        {
            "$group": {
                "_id": "$alert_date",
                "count": {"$sum": 1}
            }
        }
    ]

    result = list(alerts_col.aggregate(pipeline))
    db_counts = {r["_id"]: r["count"] for r in result}

    final_counts = [db_counts.get(d, 0) for d in dates]

    return jsonify({
        "dates": dates,
        "counts": final_counts
    })
