"""Run the Telegram moderation bot."""
import sys
from perspectiva import config, bot

if __name__ == "__main__":
    if not config.BOT_TOKEN or config.BOT_TOKEN == "PASTE_YOUR_BOT_TOKEN_HERE":
        print("ERROR: BOT_TOKEN is not set. Copy .env.example to .env and fill it in.")
        sys.exit(1)
    bot.main()
