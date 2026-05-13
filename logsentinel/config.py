import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent

class Config:
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR}/logsentinel.db")
    RULES_DIR: str = os.getenv("RULES_DIR", str(BASE_DIR / "rules"))
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    ML_CONTAMINATION: float = float(os.getenv("ML_CONTAMINATION", "0.05"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "change-me-in-production")


config = Config()
