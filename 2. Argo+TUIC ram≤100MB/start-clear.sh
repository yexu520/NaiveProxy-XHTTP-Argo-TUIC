#!/bin/bash

cd "$(dirname "$0")"

chmod +x ./index-clear.js 2>/dev/null || true

mkdir -p .tmp

echo "[INFO] starting main program (index-clear.js)..."

export MALLOC_ARENA_MAX=2

while true; do

    node --max-old-space-size=18 --expose-gc index-clear.js

    EXIT_CODE=$?

    if [ $EXIT_CODE -eq 0 ]; then
        echo "[INFO] main program exited normally."
        break
    fi

    echo "[warn] index-clear.js exited unexpectedly (code: $EXIT_CODE), restarting in 5s..."
    sleep 5
done
