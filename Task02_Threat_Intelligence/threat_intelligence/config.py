
from pathlib import Path

# Project directories
BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
BACKUP_DIR = BASE_DIR / "backups"
LOG_DIR = BASE_DIR / "logs"

# Database and logging paths
DATABASE_PATH = DATA_DIR / "threat_intelligence.db"
AUDIT_LOG_PATH = LOG_DIR / "audit.log"

# Supported detection modules
SUPPORTED_MODULES = (
    "process",
    "persistence",
    "network",
)

# Threat categories agreed with Task 01
THREAT_CATEGORIES = (
    "malicious_process",
    "unauthorized_execution",
    "malicious_ip",
    "malicious_domain",
    "protected_resource_modification",
)

# Normalized confidence range
MIN_CONFIDENCE = 0.0
MAX_CONFIDENCE = 1.0

# Task 01 enforcement thresholds
ENFORCEMENT_THRESHOLDS = {
    "malicious_ip": 0.8,
    "malicious_domain": 0.8,
    "malicious_process": 0.9,
    "unauthorized_execution": 0.9,
    "protected_resource_modification": 0.9,
}

# Ensure required directories exist
for directory in (DATA_DIR, BACKUP_DIR, LOG_DIR):
    directory.mkdir(parents=True, exist_ok=True)
