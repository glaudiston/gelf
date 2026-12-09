array_add(){
	local array_addr="$1";
	local array_size="$2";
	local item_addr="$3";
	local item_type="$4";
	local item_value="$5";
	local code="";
	# The callee's get_arg recognizes DYNAMIC_ARGUMENT (3) as "string argument"
	# ([[cell]] -> string address). Concat results are DYNAMIC_STRING (4) so
	# ret() single-derefs them; normalize at the push site so get_arg needs no
	# change.
	if [ "$item_type" == "$SYMBOL_TYPE_DYNAMIC_STRING" ]; then
		item_type="$SYMBOL_TYPE_DYNAMIC_ARGUMENT";
	fi;
	if [ "$item_addr" == "" ]; then
		# this is the case of hard coded values SYMBOL_TYPE_HARD_CODED=0;
		# we can't put the direct value because it will fail to be parsed
		# when sent over arguments. it need to be ref. but we can't push twice
		if [ "$item_value" == "" ]; then
			# an empty hardcoded value (e.g. `: empty`) still needs its 8-bit
			# slot: skipping it shifted every (value,type) pair, so get_arg
			# read past the pushed block into the process stack (argc) and
			# copied garbage (e.g. \x01) as the empty prefix.
			push_imm 0;
		else
			push_imm "$item_value";
		fi;
	else
		push_imm "$item_addr";
	fi;
	push_imm $item_type;
}
array_end(){
	local array_addr="$1";
	local array_size="$2";
	# put the array size in the stack
	push_imm $array_size;
	# save the array addr outside the stack(in the main memory)
	mov "[$array_addr]" rsp;
	#mov rsp rax;
	#add $(( array_size * 8 -8)) rax;
	#mov rax "$array_addr";
}
