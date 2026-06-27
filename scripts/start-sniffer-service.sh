#!/bin/bash
# Start the sniffer-service as a true daemon that survives shell exit.
# Uses double-fork to detach from any controlling terminal.

cd /home/z/my-project/mini-services/sniffer-service

LOG=/tmp/sniffer-service.log
PIDFILE=/tmp/sniffer-service.pid

# Kill existing instance if any
if [ -f "$PIDFILE" ]; then
    OLDPID=$(cat "$PIDFILE")
    if kill -0 "$OLDPID" 2>/dev/null; then
        kill "$OLDPID" 2>/dev/null
        sleep 1
    fi
    rm -f "$PIDFILE"
fi

# Double-fork daemon pattern
(
    # First fork
    setsid bun run dev > "$LOG" 2>&1 < /dev/null &
    PID=$!
    echo "$PID" > "$PIDFILE"
    # Exit parent shell immediately; the setsid child keeps running
) &

# Wait briefly for the service to come up
sleep 2

# Verify it's running
if [ -f "$PIDFILE" ]; then
    PID=$(cat "$PIDFILE")
    if kill -0 "$PID" 2>/dev/null; then
        echo "sniffer-service started (PID=$PID)"
    else
        echo "sniffer-service failed to start - check $LOG"
        cat "$LOG"
        exit 1
    fi
else
    echo "Failed to write PID file"
    exit 1
fi
