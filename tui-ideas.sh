# --- UI Components ---
draw_progress_bar() {
    local current=$1
    local total=$2
    local percent=$(( current * 100 / total ))
    local filled=$(( percent / 5 ))
    local empty=$(( 20 - filled ))
    
    printf " Progress: ["
    printf "%${filled}s" | tr ' ' '█'
    printf "%${empty}s" | tr ' ' '░'
    printf "] %d%%\n" "$percent"
}

render_screen() {
    local total=${#TASK_LIST[@]}
    local completed=0
    
    # Return cursor to top-left (buffered feel)
    echo -ne "${CURSOR_HOME}"
    
    echo -e "${BOLD}🚀 PARALLEL RUNNER${NC} ${DIM}(Alt-Buffer Mode)${NC}"
    echo -e " Controls: ${YELLOW}[c] Cancel All  [q] Quit${NC}"
    echo -e "------------------------------------------------------------"

    for i in "${!TASK_LIST[@]}"; do
        local name="${TASK_LIST[$i]}"
        local status="PENDING"
        local elapsed="0s"

        if [[ -f "$TMP_DIR/status_$i" ]]; then
            local code=$(cat "$TMP_DIR/status_$i")
            [[ $code -eq 0 ]] && status="PASS" || status="FAIL"
            local start=$(cat "$TMP_DIR/start_$i")
            local end=$(cat "$TMP_DIR/end_$i")
            elapsed=$(( end - start ))s
            ((completed++))
        elif [[ -f "$TMP_DIR/start_$i" ]]; then
            status="RUNNING"
            local start=$(cat "$TMP_DIR/start_$i")
            elapsed=$(( $(date +%s) - start ))s
        fi

        local color=$NC
        [[ "$status" == "PASS" ]] && color=$GREEN
        [[ "$status" == "FAIL" ]] && color=$RED
        [[ "$status" == "RUNNING" ]] && color=$BLUE

        printf "%-20s [%b%s%b] %s\n" "$name" "$color" "$status" "$NC" "$elapsed"
    done

    echo -e "------------------------------------------------------------"
    draw_progress_bar "$completed" "$total"
}

show_final_report() {
    # Leave the alternate buffer so the report is printable/scrollable in main history
    echo -ne "${ALT_BUF_OFF}${CURSOR_SHOW}"
    echo -e "\n${BOLD}Final Execution Report${NC}"
    echo "====================================="
    
    local failed_any=false
    for i in "${!TASK_LIST[@]}"; do
        local code=$(cat "$TMP_DIR/status_$i")
        if [[ $code -eq 0 ]]; then
            echo -e "[${GREEN}PASS${NC}] ${TASK_LIST[$i]}"
        else
            echo -e "[${RED}FAIL${NC}] ${TASK_LIST[$i]} (Code: $code)"
            failed_any=true
        fi
    done

    if [ "$failed_any" = true ]; then
        echo -e "\n${RED}${BOLD}Failure Details:${NC}"
        for i in "${!TASK_LIST[@]}"; do
            if [[ $(cat "$TMP_DIR/status_$i") -ne 0 ]]; then
                echo -e "${YELLOW}--> ${TASK_LIST[$i]}${NC}"
                sed 's/^/  /' "$TMP_DIR/out_$i"
                echo -e "${DIM}------------------------------------------------${NC}"
            fi
        done
    else
        echo -e "\n${GREEN}✨ All tasks completed successfully!${NC}"
    fi
}

# --- Mock Tasks ---

# --- Main ---

# Enter the "TUI Zone"
echo -ne "${ALT_BUF_ON}${CURSOR_HIDE}${CLEAR_SCREEN}"

for i in "${!TASK_LIST[@]}"; do
    run_task "$i" "${TASK_LIST[$i]}" &
    TASK_PIDS[$i]=$!
done

show_final_report
# --- Configuration ---
REPLAY_FILE="$LOG_DIR/replay.tui"

# Open the replay file
exec 5>> "$REPLAY_FILE"

# --- The Player (The "Video" Engine) ---
play_replay() {
    local file=$1
    if [[ ! -f "$file" ]]; then
        echo "No replay file found."
        return
    fi

    # Enter Alt-Buffer for the playback
    echo -ne '\e[?1049h\e[?25l\e[2J'

    local last_ts=0
    
    # Read the file line by line
    while IFS='|' read -r ts data; do
        # Calculate the delta between the current timestamp and the last one
        # we divide by 1,000,000,000 because the timestamp is in nanoseconds
        if [[ $last_ts -ne 0 ]]; then
            local delta=$(( (ts - last_ts) / 1000000000 ))
            # If the delta is 0 (very fast event), we don't sleep.
            # Otherwise, we sleep for the exact duration.
            if [[ $delta -gt 0 ]]; then
                sleep "$delta"
            fi
        fi
        
        # Print the ANSI data exactly as it was recorded
        echo -ne "$data"
        last_ts=$ts
    done < "$file"

    # Exit Alt-Buffer
    echo -ne '\e[?25h\e[?1049l'
}

# --- Simulation of a TUI Process ---

# Initialize the "video" with a clear screen
dispatch_timed "\e[H\e[2J🚀 TUI Session Starting...\n"

tasks=("DB_Init" "API_Ping" "Auth_Check" "Cache_Warm")
for task in "${tasks[@]}"; do
    dispatch_timed "\e[H🏃 Running: $task ...\n"
    sleep 0.7 # Simulate work
    dispatch_timed "\e[H✅ $task: SUCCESS\n"
    sleep 0.3
done

dispatch_timed "\e[H✨ All tasks finished! \n"

# Close file
exec 5>&-

# --- Testing the Playback ---

echo "Recording finished. Now playing back the 'video'..."
sleep 1
play_replay "$REPLAY_FILE"
