"""
PERSPECTIVA ANTI-SPAM — central configuration.
All settings come from environment variables (see .env.example).
"""
import os
import logging
from dotenv import load_dotenv

load_dotenv()

# --- Telegram ---------------------------------------------------------
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_IDS = [int(x) for x in os.getenv("ADMIN_IDS", "").split(",") if x.strip()]
TARGET_CHATS = [int(x) for x in os.getenv("TARGET_CHATS", "").split(",") if x.strip()]

# --- Storage ----------------------------------------------------------
DB_PATH = os.getenv("DB_PATH", "data/perspectiva.db")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# --- AI provider ------------------------------------------------------
AI_PROVIDER = os.getenv("AI_PROVIDER", "local").lower()  # local | openai_compat | none
AI_API_KEY = os.getenv("AI_API_KEY", "")
AI_BASE_URL = os.getenv("AI_BASE_URL", "http://localhost:11434/v1")
AI_MODEL = os.getenv("AI_MODEL", "llama3")
AI_ENABLED = AI_PROVIDER != "none"

# --- Flood / repetition ----------------------------------------------
FLOOD_MESSAGES = int(os.getenv("FLOOD_MESSAGES", "5"))
FLOOD_WINDOW = int(os.getenv("FLOOD_WINDOW", "10"))
REPEAT_LIMIT = int(os.getenv("REPEAT_LIMIT", "3"))
REPEAT_WINDOW = int(os.getenv("REPEAT_WINDOW", "60"))

# --- Attack detection -------------------------------------------------
MASS_JOIN_LIMIT = int(os.getenv("MASS_JOIN_LIMIT", "8"))
MASS_JOIN_WINDOW = int(os.getenv("MASS_JOIN_WINDOW", "60"))
COORD_SPAM_USERS = int(os.getenv("COORD_SPAM_USERS", "4"))
COORD_SPAM_WINDOW = int(os.getenv("COORD_SPAM_WINDOW", "30"))

# --- Admin Mini App ---------------------------------------------------
ADMIN_HOST = os.getenv("ADMIN_HOST", "0.0.0.0")
ADMIN_PORT = int(os.getenv("ADMIN_PORT", "8080"))
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "change-me-in-production")
MINI_APP_URL = os.getenv("MINI_APP_URL", "")


def setup_logging() -> logging.Logger:
    logging.basicConfig(
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        level=getattr(logging, LOG_LEVEL, logging.INFO),
    )
    return logging.getLogger("perspectiva")


log = setup_logging()
