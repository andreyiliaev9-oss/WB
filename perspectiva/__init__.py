"""PERSPECTIVA ANTI-SPAM — free intelligent Telegram community protection."""
__version__ = "0.1.0"

# Re-export the shared logger so `from . import log` works in submodules.
from .config import log  # noqa: E402,F401
