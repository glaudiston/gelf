#!/usr/bin/env bash

# The script we want to test
TARGET_SCRIPT=$1

if [[ -z "$TARGET_SCRIPT" ]]; then
    echo "Usage: $0 <script_to_test>"
    exit 1
fi

# 1. Create a Named Pipe (FIFO)
# This will act as our "Fake" Standard Input
FIFO_NAME="dumb_stdin_$(date +%s)"
mkfifo "$FIFO_NAME"

# 2. Start a background process to keep the FIFO open.
# If we don't do this, the target script will see an EOF 
# and exit immediately. We just feed it nothing.
cat < /dev/null > "$FIFO_NAME" &
FIFO_PID=$!

echo "--- 🛠️  Bash-Only Dumb Terminal Wrapper ---"
echo "--- Logic: FD1=TTY (Pass), FD0=FIFO (Fail Probe) ---"
echo "--------------------------------------------"

# 3. THE MAGIC LINE:
# We redirect stdin (<) from our FIFO.
# We leave stdout (1) alone, so it remains connected to the real terminal.
# The target script will see [ -t 1 ] as TRUE.
# But when it reads for the ANSI response, it reads from the FIFO, not the TTY.
./"$TARGET_SCRIPT" < "$FIFO_NAME"

# Cleanup
kill $FIFO_PID 2>/dev/null
rm "$FIFO_NAME"
