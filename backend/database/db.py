from pymongo import MongoClient
from config import MONGO_URI, DB_NAME

client = MongoClient(MONGO_URI)
db = client[DB_NAME]

# ✅ FINAL collection names (single source of truth)
vulnerabilities_col = db["vulnerabilities"]
alerts_col = db["alerts"]
