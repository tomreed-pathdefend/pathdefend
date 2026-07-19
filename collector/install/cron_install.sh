#!/bin/bash
# PathDefend Collector — Linux/Mac cron installer
# Usage: bash install/cron_install.sh [collector_dir] [hour]

set -e

COLLECTOR_DIR="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
HOUR="${2:-2}"
PYTHON="${PYTHON:-python3}"
LOG_DIR="$COLLECTOR_DIR/logs"

# Read hour from config.yaml if present
CONFIG="$COLLECTOR_DIR/config.yaml"
if [ -f "$CONFIG" ]; then
    CONFIG_HOUR=$(grep -E '^\s*hour:' "$CONFIG" | awk '{print $2}' | head -1 | tr -d ' ')
    if [ -n "$CONFIG_HOUR" ] && [ "$CONFIG_HOUR" -eq "$CONFIG_HOUR" ] 2>/dev/null; then
        HOUR=$CONFIG_HOUR
    fi
fi

mkdir -p "$LOG_DIR"

CRON_LINE="0 $HOUR * * * cd $COLLECTOR_DIR && $PYTHON collect.py --once >> $LOG_DIR/cron.log 2>&1"

# Remove any existing PathDefend Collector cron entries
(crontab -l 2>/dev/null | grep -v "pathdefend-collector\|pathdefend collector\|collect.py --once") | \
    crontab - 2>/dev/null || true

# Add the new entry
(crontab -l 2>/dev/null; echo "# PathDefend Collector"; echo "$CRON_LINE") | crontab -

echo ""
echo "PathDefend Collector scheduled successfully."
echo "  Runs daily at: $HOUR:00 (local time)"
echo "  Working dir:   $COLLECTOR_DIR"
echo "  Log file:      $LOG_DIR/cron.log"
echo ""
echo "To verify: crontab -l"
echo "To run now: cd $COLLECTOR_DIR && $PYTHON collect.py --once"
