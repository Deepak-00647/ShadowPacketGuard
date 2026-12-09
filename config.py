"""
Application configuration.
Loads settings from environment variables with safe local defaults.
"""
import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _database_uri():
    # Render provides DATABASE_URL. SQLAlchemy 2.x expects postgresql://.
    uri = os.environ.get("DATABASE_URL") or os.environ.get("NETSCOPE_DB_URI")
    if uri:
        if uri.startswith("postgres://"):
            uri = "postgresql+psycopg://" + uri[len("postgres://"):]
        elif uri.startswith("postgresql://"):
            uri = "postgresql+psycopg://" + uri[len("postgresql://"):]
        return uri
    return f"sqlite:///{os.path.join(BASE_DIR, 'database', 'netscope.db')}"


class Config:
    # --- Core / Security ---
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.environ.get("NETSCOPE_SECRET_KEY")
    WTF_CSRF_ENABLED = True
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # --- Database ---
    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # SQLite needs this option for the existing background capture thread.
    SQLALCHEMY_ENGINE_OPTIONS = (
        {"connect_args": {"check_same_thread": False}}
        if SQLALCHEMY_DATABASE_URI.startswith("sqlite:")
        else {}
    )

    # --- Paths ---
    LOG_DIR = os.environ.get("SHADOWPACKETGUARD_LOG_DIR", os.path.join(BASE_DIR, "logs"))
    REPORT_DIR = os.environ.get("SHADOWPACKETGUARD_REPORT_DIR", os.path.join(BASE_DIR, "reports"))

    # --- Deployment mode ---
    HOSTED_MODE = os.environ.get("SHADOWPACKETGUARD_HOSTED", "").lower() in {"1", "true", "yes"}
    ENABLE_LOCAL_CAPTURE = not HOSTED_MODE

    # --- Capture ---
    MAX_PACKETS_PER_SESSION = int(os.environ.get("NETSCOPE_MAX_PACKETS", 200000))
    CAPTURE_BATCH_FLUSH_SIZE = 50

    # --- Threat detection thresholds ---
    PORT_SCAN_UNIQUE_PORTS_THRESHOLD = 15
    PORT_SCAN_WINDOW_SECONDS = 10
    SYN_FLOOD_THRESHOLD = 100
    SYN_FLOOD_WINDOW_SECONDS = 10
    ICMP_FLOOD_THRESHOLD = 50
    ICMP_FLOOD_WINDOW_SECONDS = 10
    UDP_FLOOD_THRESHOLD = 200
    UDP_FLOOD_WINDOW_SECONDS = 10
    ABNORMAL_RATE_PPS_THRESHOLD = 500
    LARGE_BURST_PACKET_COUNT = 300
    LARGE_BURST_WINDOW_SECONDS = 2
    SUSPICIOUS_PORTS = {23, 2323, 3389, 445, 135, 1433, 3306, 6379, 9200, 27017}


class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True

    @classmethod
    def validate(cls):
        if not cls.SECRET_KEY:
            raise RuntimeError("SECRET_KEY must be configured in production.")
        if cls.SQLALCHEMY_DATABASE_URI.startswith("sqlite:"):
            raise RuntimeError("Production requires a persistent PostgreSQL DATABASE_URL.")
        if not cls.HOSTED_MODE:
            raise RuntimeError("Production must set SHADOWPACKETGUARD_HOSTED=true so the web server never captures its own interfaces.")
