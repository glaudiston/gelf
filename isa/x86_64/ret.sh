#!/bin/bash

function ret()
{
	local symbol_value="${1:-}";
	local symbol_type="${2:-}";
	# Types for return
	# Near return (same segment)
	local NEAR_RET="c3";
	local NEAR_RET_WITH_VALUE="c2"; #pop imm16 bytes from stack
	# Far return (inter segment)
	local FAR_RET="cb";
	local FAR_RET_WITH_VALUE="ca"; #pop imm16 bytes from stack
	# Inter-privilege-level far return

	# currently just need the near return
	#

	#local LEAVE="\xc9"; #seems leave breaks in a segfault
	if [ "$symbol_value" != "" ]; then
		mov rdi ${symbol_value:=0};
		if [ "$symbol_type" == $SYMBOL_TYPE_DYNAMIC_ARGUMENT ]; then
			# DYNAMIC_ARGUMENT (raw @N) stores in [addr] a POINTER to the argument
			# data copied into the mmap region by get_arg; the real value lives one
			# indirection deeper: [addr] -> ptr -> value. set_increment already does
			# this double dereference; ret must match or it returns the pointer
			# (whose low byte looked like a constant 8) instead of the value.
			mov rdi [rdi];
			mov rdi [rdi];
		elif [ "$symbol_type" != $SYMBOL_TYPE_HARD_CODED ]; then
			mov rdi [rdi];
		fi;
	fi;
	# run RET
	printf "${NEAR_RET}";
}

