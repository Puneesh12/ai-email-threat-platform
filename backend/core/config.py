"""
Config — loads all environment variables in one place.

WHY THIS EXISTS:
  Never hardcode secrets or settings directly in code.
  Every other module imports from here — one place to change things.
  In production these come from real env vars, not .env files.
"""

import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    APP_ENV: str = os.getenv("APP_ENV", "development")

    # Phase 5 — Threat Intel (empty until we reach that phase)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str  = os.getenv("ABUSEIPDB_API_KEY", "")
    URLSCAN_API_KEY: str    = os.getenv("URLSCAN_API_KEY", "")

    # Phase 6 — AI Engine
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")

settings = Settings()
