#!/usr/bin/env bash
#TODO: use event bus for logs:
#		why? because we can centralize the architecture and generat multiple outputs with log observers
#TODO: create blockchain hash for every event in event bus and return it to the event trigger
#		why? because it gives:
#			- an auditabe data and ensure the data consistency:
#				- And auditor can recalculate the hashes to certify the data was not modified by a hardware error or attacker;
#			- log traceability linking triggers and observers in an async context
set -euo pipefail
. ./event.sh
. ./ansi_term_codes.sh
# --- UI Design Templates (The "CSS" of the script) ---
# You can change these without touching any logic!
UI_HEADER="🚀 TASK RUNNER v1.0 | %T% | Status: %S%"
UI_TASK_LINE="[{{status}}] {{task}} - {{msg}} | {{timer}}"
UI_FOOTER="Press [q] to quit"

# --- The Template Engine ---

# This function takes a template and replaces placeholders with values
# It also returns the length of the string
render_template() {
    local template=$1
    shift
    local result=$template
    
    # We expect arguments in pairs: "key=value"
    for arg in "$@"; do
        local key="${arg%%=*}"
        local val="${arg#*=}"
        # Replace {{key}} with value
        result="${result//\{\{$key\}\}/$val}"
    done
    echo -e "$result"
}

# --- The Layout Manager ---

# Renders the header and footer (the "Frame")
draw_frame() {
	local status_text="Running..."
	local current_time=$(date +"%H:%M:%S")
    
	# Render Header
	local header=$(echo "$UI_HEADER" | sed "s/%T%/$current_time/g; s/%S%/$status_text/g")
	echo -ne "$(term_move 1 1)${TERM_STYLE_BOLD}${header}${TERM_COLOR_RESET}"
    
	# Render Footer (Fixed at the bottom)
	local footer_line=$(( $(get_map_count TASK_POSITIONS) + 3 ))
	echo -ne "$(term_move ${footer_line} 1)${TERM_COLOR_BLUE}${UI_FOOTER}${TERM_COLOR_RESET}"
}

# Renders a full task line and calculates where the timer is
render_task_line() {
    local task=$1
    local status=$2
    local msg=$3
	local line=$(get_map_value TASK_POSITIONS $task)

    # 1. Determine color based on status
    local color=$TERM_COLOR_RED
    [[ "$status" == "PASS" ]] && color=$TERM_COLOR_GREEN
    [[ "$status" == "RUNNING" ]] && color=$TERM_COLOR_BLUE

    # 2. Fill the template
    # Note: We leave {{timer}} as a placeholder for now to calculate its position
    local line_text=$(render_template "$UI_TASK_LINE" \
        "status=${color}${status}${TERM_COLOR_RESET}" \
        "task=$task" \
        "msg=$msg" \
        "timer=")

    # 3. Calculate the surgical offset of the timer
    # We find where the "00s" part starts in the rendered string
    # We use a helper to strip ANSI codes to get the real column
    local printable=$(echo -e "$line_text" | sed 's/\x[0-9;]*m//g')
    # The timer is at the end of our template, so we find the offset
    # In our template " {{timer}}", the timer starts after the length of the rest
    local timer_start_idx=${#printable}
    # We subtract the length of "00s" to find the start
    set_map_item TASK_TIMER_COL $task $(( timer_start_idx - 2 )) 

    # 4. Print the line
    echo -ne "\e[${line};1H${line_text}"
}

# --- The Observers ---

tui_task_observer() {
    local task=$1; local status=$2; local msg=$3
    set_map_item TASK_STATUS $task $status
    render_task_line "$task" "$status" "$msg"
}

tui_task_tick_update() {
	local task="$1";
	local now=$(date +%s);
	local status="$(get_map_value TASK_STATUS $task)";
	[ "$status" == PASS ] && return;
	[ "$status" == FAIL ] && return;
	local start=$(get_map_value TASK_START_TIME $task)
	[ "$start" == "" ] && start=$now;
	local elapsed=$(( $now - start ))
	local line=$(get_map_value TASK_POSITIONS $task)
	local col=$(get_map_value TASK_TIMER_COL $task)
	echo -ne "\e[${line};${col}H${elapsed}s"
}
tui_tick_observer() {
	for ((t=0; t<$(get_map_count TASK_STATUS); t++)); do
		local k=$(get_map_key TASK_STATUS $t)
		tui_task_tick_update "$k";
	done
}

screen_buffer_on(){
	printf "${TERM_CURSOR_OFF}"
	printf "${TERM_ALT_BUFFER_ON}"
	printf "${TERM_CLEAR}";
}
screen_buffer_off(){
	echo "screen_buffer_off" >> $EVENT_STORE
	printf "${TERM_ALT_BUFFER_OFF}";
	printf "${TERM_CURSOR_ON}";
}

set_tasks(){
	TASKS=("Disk_Check" "Net_Ping" "API_Auth")
	for i in "${!TASKS[@]}"; do
		local task=${TASKS[i]}
		sleep $(( RANDOM % 10 )) & # fake task just for tests
		set_map_item TASK_PIDS $task $!
		set_map_item TASK_POSITIONS $task $((i + 2))
		# Initialize the line
		local status="PENDING";
		set_map_item TASK_STATUS $task "$status";
		render_task_line "${task}" "$status" "Waiting..."
	done
}

ticker(){
	# Ticker
	(
		while true; do
			sleep 1
			log_event "TICK" "SYS"
		done
	) &
	TICK_PID=$!
}

# Start tasks
start_tasks(){
	(
		set_map_item TASK_START_TIME Disk_Check $(date +%s)
		log_event "TASK" "Disk_Check" "RUNNING" "Scanning..."
		sleep 3
		log_event "TASK" "Disk_Check" "PASS" "Done!"
		
		set_map_item TASK_START_TIME Net_Ping $(date +%s)
		log_event "TASK" "Net_Ping" "RUNNING" "Pinging..."
		sleep 2
		log_event "TASK" "Net_Ping" "FAIL" "Timeout"
	) &
	TASKS_PID=$!
}

cleanup(){
	kill $TICK_PID 2>/dev/null
	kill -0 $TASKS_PID 2>/dev/null && kill $TASKS_PID
	datatypes_cleanup
	screen_buffer_off
	killall_tasks
}

. backtrace.sh
debug() {
	# shellcheck disable=SC2145
	echo "DEBUG $@ $(backtrace)" >> "$EVENT_STORE"
}

killall_tasks(){
	declare -a v=$(get_array "TASK_PIDS")
	for pid in "${v[@]}"; do 
		kill "$pid" 2>/dev/null; 
	done
}
input_loop(){
	while read -sn 1 key;
	do
		if [[ $key == "q" ]]; then
			exit
			break
		fi
	done
}

main(){
	trap cleanup SIGINT SIGTERM EXIT
	screen_buffer_on
	draw_frame
	set_tasks

	subscribe "TICK" draw_frame
	subscribe "TASK" tui_task_observer
	subscribe "TICK" tui_tick_observer
	ticker
	start_tasks
	input_loop
}
main
