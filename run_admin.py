"""Run the admin Mini App web backend (Flask)."""
from perspectiva import config, admin

if __name__ == "__main__":
    if not config.BOT_TOKEN or config.BOT_TOKEN == "PASTE_YOUR_BOT_TOKEN_HERE":
        print("ERROR: BOT_TOKEN is required for WebApp initData validation.")
        raise SystemExit(1)
    admin.run()
