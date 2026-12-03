#!/bin/sh
# Start the service. Hosting platforms inject $PORT for the web (Mini App)
# process; locally no $PORT is set, so the bot is the foreground process.
set -e

if [ -n "$PORT" ]; then
  # Hosting model: serve the admin Mini App on $PORT, run the bot in background.
  python -m perspectiva.bot &
  BOT_PID=$!
  trap 'kill $BOT_PID 2>/dev/null' EXIT INT TERM
  exec python -m perspectiva.admin
else
  # Local model: admin panel in background, bot in foreground.
  python -m perspectiva.admin &
  ADMIN_PID=$!
  trap 'kill $ADMIN_PID 2>/dev/null' EXIT INT TERM
  exec python -m perspectiva.bot
fi
