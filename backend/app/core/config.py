from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # --- App ---
    APP_NAME: str = "Sentinel"
    ENV: str = "development"
    SECRET_KEY: str = "change-this-in-prod"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24

    # --- Databases ---
    POSTGRES_URL: str = "postgresql://sentinel:sentinel_dev_pw@localhost:5432/sentinel_db"
    MONGO_URL: str = "mongodb://localhost:27017"
    MONGO_DB_NAME: str = "sentinel_threat_intel"
    REDIS_URL: str = "redis://localhost:6379/0"
    # Comma-separated trusted browser origins, e.g. http://localhost:5173
    FRONTEND_ORIGINS: str = "http://localhost:5173"

    # --- Agent authentication ---
    # Shared key used by the local endpoint agent for scan endpoints.
    # Leave empty to require a user JWT for every scan (agent disabled).
    AGENT_API_KEY: str = ""

    # --- Scan limits and incident deduplication ---
    # Hard cap on uploaded file size. The file is read into memory for static
    # analysis, so this also bounds process memory per request.
    MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024
    # Repeat detections of the same target within this window update the
    # existing active incident instead of creating a near-duplicate row.
    DEDUPE_WINDOW_MINUTES: int = 60

    # --- Live link inspection ---
    # When on, scanning a URL also fetches it (with SSRF protections) to follow
    # redirects, read the TLS certificate and inspect the page text. This reveals
    # your IP address to the site being scanned. Set URL_DEEP_SCAN=false to keep
    # URL scans fully passive.
    URL_DEEP_SCAN: bool = True
    URL_FETCH_TIMEOUT: float = 8.0

    # --- Response actions ---
    # When true, "Block" also adds a Windows Firewall rule (IP) or a hosts-file
    # entry (domain) if the backend runs as administrator. Sentinel's own
    # blocklist is always updated either way.
    RESPONSE_OS_ENFORCEMENT: bool = True
    # Where quarantined files are kept (XOR-encoded). Empty = backend/data/quarantine
    QUARANTINE_DIR: str = ""

    # --- External threat-intel / analysis APIs ---
    VIRUSTOTAL_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    ALIENVAULT_OTX_API_KEY: str = ""
    HIBP_API_KEY: str = ""

    # --- AI (Groq: free tier, no credit card -- console.groq.com/keys) ---
    # Model IDs are retired over time. Check the live list at
    # https://api.groq.com/openai/v1/models if reports stop working.
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "openai/gpt-oss-120b"

    class Config:
        env_file = ".env"


settings = Settings()
