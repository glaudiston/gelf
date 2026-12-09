# concat_symbol_instr set addr to dyn_addr or static
# in the first item(idx=1) r8 will be cleared and the appended size will be add in r8 for each call
# $5 (optional): address of the _INTERNAL_ARGS_MMAP cell. When present the result
# buffer is allocated from the already-mmap'd args region (whose untouched bytes
# are zero, implicitly null-terminating the result) instead of pushing an 8-byte
# buffer on the stack. The stack buffer was never popped before the function's
# ret, so returning a concat result made ret pop the string bytes as the return
# address (SIGSEGV at a wild address like 0xa6101 for "a\n").
concat_symbol_instr(){
	#TODO can be improved to use MOVSQ
	local addr="$1";
	local dyn_addr="$2";
	local size="$3";
	local idx="$4";
	local mmap_cell="${5:-}";
	#local mmap_size_code="$(mov $(( 1 << 12 )) rsi)";
	#local mmap_code="$(sys_mmap "${mmap_size_code}")"
	# unable to move addr to addr;
	# so let's mov addr to a reg,
	# then reg to addr;
	if [ "$idx" == 1 ]; then # on first item zero r8 to accum the size
		xor r8 r8;
		if [ "$mmap_cell" != "" ]; then
			# the cell holds the next free position in the args mmap region
			# (maintained by get_arg); allocate the result buffer there.
			mov rax "[${mmap_cell}]";
			mov "[$dyn_addr]" rax;
		else
			push r8;	# create zeroed target space at stack;
			mov "[$dyn_addr]" rsp;
		fi;
	fi;
	if [ "$size" -eq -1 ]; then
		mov rsi "[${addr}]"; # source is addr
		detect_string_length rsi rdx rax; # the return is set at rdx
		mov rcx rdx;
		# but we need it on rcx because REP decrements it
	elif [ "$size" -eq -2 ]; then # procedure pointer
		mov rsi "[$addr]"; # source addr
		# the return is set at rdx
		mov rcx rdx;
		# but we need it on rcx because REP decrements it
		return;
	else
		mov rsi "$addr"; # source addr
		mov rcx $size;
	fi;
	if [ "$mmap_cell" != "" ]; then
		mov rdi "[$dyn_addr]"; # target addr: result buffer in the mmap region
	else
		mov rdi rsp; # target addr
	fi;
	add rdi r8;
	add r8 rcx;
	# if addr is 0 allocate some address to it.
	# cmp rdi
	# jg .(alloc mem instr len)
	# alloc mem
	local REP=f3;
	local MOVSB=a4;
	printf "${REP}${MOVSB}";
}

# concat_commit_instr advances the args mmap free pointer past the concat
# result buffer, so a second concat in the same scope does not reuse the same
# bytes. Called after the last operand: r8 holds the total concatenated size
# and [dyn_addr] holds the buffer start.
concat_commit_instr(){
	local dyn_addr="$1";
	local mmap_cell="$2";
	mov rax "[$dyn_addr]";
	add rax r8;
	or rax 7;
	inc rax;
	mov "[$mmap_cell]" rax;
}

