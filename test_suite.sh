#!/bin/bash
set -euo pipefail

RED='\033[0;31m';
GREEN='\033[0;32m';
NC='\033[0m';

msg(){ echo -en "$1${FUNCNAME[1]^^}$NC "; shift; echo $@; }
error(){ msg $RED $@; }
fail(){ msg $RED $@; }
pass(){ msg $GREEN; }

compile_test(){
	mkdir -p tests;
	local testname=${FUNCNAME[1]}
	if [ -f "tests/$testname" ]; then
		# remove previous compilation files
		rm tests/${testname}* 2>/dev/null;
	fi;
	./gelf <(cat) tests/$testname 2>tests/${testname}.build-stderr;
	r=$?;
	if [ $r -ne 0 ]; then
		error	compilation failed. See tests/${testname}.build-stderr;
		return $r;
	fi;
	chmod +x ./tests/${testname};
}

run_test(){
	local n="${FUNCNAME[1]}";
	if [ "${#n}" == 0 ]; then
		fail "run_test should be called from a function that creates and elf file with it's name";
		return;
	fi;
	local elf_name="./tests/$n";
	cmd="$elf_name";
	while (( ${#@} > 0 )); 
	do {
		cmd="${cmd} '$1'"
		shift;
	};
	done
	#echo "run command: [$cmd]" >&2;
	eval "${cmd}"
	#${elf_name} $@ # this does not work because empty arguments are removed
}

expect(){
	local r="${1:-}";
	local er="${2:-}";
	local eo="${3:-}";
	local o="${4:-}";
	if [ "$r" != "$er" ]; then
		fail "expected [${er}] but got [$r] at exit code";
		return 1;
	fi;

	if [ "$o" != "$eo" ]; then
		fail "\n\texpected\t[$eo]\n\tbut got\t\t[$o]";
		return 2;
	fi;
	pass;
}

run_and_report(){
	local testcase=$1
	local tmo="${TEST_TIMEOUT:-300}"
	# Watchdog: if this test exceeds ${tmo}s (compiler hang, binary blocking
	# on I/O, deadlock, ...) report FAIL (timeout) and kill the whole process
	# group of the test, so one stuck test cannot block the suite's `wait`
	# forever. Needs run_all to enable job control (set -m) so that each
	# background test is its own process group leader.
	local jpid=$BASHPID
	(
		sleep "$tmo";
		# only act if the test job is still alive; otherwise the test already
		# finished and this watchdog was merely slow to be cleaned up
		if kill -0 "$jpid" 2>/dev/null; then
			timeout_line=" - $testcase\t...FAIL (timeout after ${tmo}s)";
			echo -e "$timeout_line";
			echo -e "$timeout_line" >&2;
			kill -9 -"$jpid" 2>/dev/null;
		fi;
		exit 0;
	) &
	local wd=$!;
	local out=$(echo -e " - $testcase\t...$($testcase)");
	echo "$out";
	echo "$out" >&2;
	kill -9 "$wd" 2>/dev/null || true;
	wait "$wd" 2>/dev/null || true;
}
summarize(){
	local test_count="$1";
	local output="$2";
	local test_count_fail=$(echo "$output" | grep FAIL | grep -c "");
	local test_count_pass=$(echo "$output" | grep PASS | grep -c "");
	echo -e "
Resume:
	Test functions:\t$test_count
	Passed:\t$test_count_pass
	Failed:\t$test_count_fail
"
[ "$(( test_count_fail +test_count_pass ))" != "$test_count" ] && echo "some test functions have multiple subtests"
}

run_all(){
	local test_list=$({
		[ $# -eq 0 ] && 
			declare -f | grep -E ^test_ | cut -d ' ' -f1 ||
			echo $@;
	});
	local test_count=$(echo "$test_list" | grep -c "");
	# job control: each background test becomes its own process group leader,
	# which the per-test watchdog (run_and_report) uses to kill stuck tests.
	# Tests must be forked directly from this shell: bash only makes async
	# jobs group leaders when job control is on AND they are not forked from
	# a pipeline/command-substitution subshell.
	set -m;
	local OUT_FILE;
	OUT_FILE="$(mktemp)";
	for f in $test_list; do run_and_report $f >>"$OUT_FILE" & done;
	wait;
	set +m;
	local OUT_TEXT;
	OUT_TEXT="$(cat "$OUT_FILE")";
	rm -f "$OUT_FILE";
	echo "$test_list" | while read l; do
		echo -e "$OUT_TEXT" | grep -q "$l" || echo "WARNING: TEST RESULT MISSING FOR [$l] check if it is still running as zombie";
	done
	summarize "$test_count" "$OUT_TEXT";
}

kill_stuck(){
	pkill -f ./tests/
}
run_all "${@}";
