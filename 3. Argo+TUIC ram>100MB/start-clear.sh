#!/bin/bash

cd "$(dirname "$0")" || exit 1

chmod +x ./index-clear.js 2>/dev/null || true
mkdir -p .tmp

export MALLOC_ARENA_MAX=2
export UV_THREADPOOL_SIZE=2
export NODE_NO_WARNINGS=1

MEM_BYTES=0
if [ -f "/sys/fs/cgroup/memory.max" ]; then
    MEM_BYTES=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)
elif [ -f "/sys/fs/cgroup/memory/memory.limit_in_bytes" ]; then
    MEM_BYTES=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)
fi

case "$MEM_BYTES" in
    ''|*[!0-9]*)
        TOTAL_RAM_MB=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')
        ;;
    *)
        if [ "$MEM_BYTES" -gt 9223372036854771712 ] 2>/dev/null; then
            TOTAL_RAM_MB=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')
        else
            TOTAL_RAM_MB=$((MEM_BYTES / 1024 / 1024))
        fi
        ;;
esac

if [ -z "$TOTAL_RAM_MB" ] || [ "$TOTAL_RAM_MB" -eq 0 ] 2>/dev/null; then
    TOTAL_RAM_MB=128
fi

if [ "$TOTAL_RAM_MB" -lt 160 ]; then
    NODE_MEM=18
    NODE_FLAGS="--optimize-for-size"
elif [ "$TOTAL_RAM_MB" -lt 256 ]; then
    NODE_MEM=40
    NODE_FLAGS="--optimize-for-size"
elif [ "$TOTAL_RAM_MB" -lt 352 ]; then
    NODE_MEM=64
    NODE_FLAGS="--optimize-for-size"
elif [ "$TOTAL_RAM_MB" -lt 448 ]; then
    NODE_MEM=80
    NODE_FLAGS=""
elif [ "$TOTAL_RAM_MB" -lt 576 ]; then
    NODE_MEM=80
    NODE_FLAGS=""
else
    NODE_MEM=256
    NODE_FLAGS=""
fi

echo "[INFO] memory: ${TOTAL_RAM_MB}MB | node heap limit: ${NODE_MEM}MB"
echo "[INFO] starting app-clear (index-clear.js)..."

while true; do
    node --max-old-space-size=${NODE_MEM} ${NODE_FLAGS} index-clear.js
    EXIT_CODE=$?

    if [ $EXIT_CODE -eq 0 ]; then
        echo "[INFO] main process exited normally."
        break
    fi

    if [ $EXIT_CODE -eq 130 ] || [ $EXIT_CODE -eq 143 ]; then
        echo "[INFO] termination signal received, stopping."
        break
    fi

    echo "[WARN] index-clear.js exited unexpectedly (code: $EXIT_CODE), restarting in 5s..."
    sleep 5
done
