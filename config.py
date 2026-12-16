"""Environment settings for the independently deployed verification service."""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

ROOT = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.getenv("VERIFICATION_DATABASE", str(ROOT / "data" / "verification.sqlite3"))).resolve()
ADMIN_USERNAME = os.getenv("VERIFICATION_ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.getenv("VERIFICATION_ADMIN_PASSWORD", "")
ADMIN_ALLOWED_TARGETS = [item.strip() for item in os.getenv("VERIFICATION_ADMIN_ALLOWED_TARGETS", "").split(",")
                         if item.strip()]
ADMIN_SESSION_SECRET = os.getenv("VERIFICATION_ADMIN_SESSION_SECRET", "")
SIGNING_PRIVATE_KEY = os.getenv("VERIFICATION_PRIVATE_KEY", "")
ALLOWED_HOSTS = [item.strip() for item in os.getenv("VERIFICATION_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
                 if item.strip()]
COOKIE_SECURE = os.getenv("VERIFICATION_COOKIE_SECURE", "true").strip().lower() in {"1", "true", "yes", "on"}