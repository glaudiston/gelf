#!/bin/bash
conditional_call(){
	local test_symbol_name="${second_elem}";
	local target="${code_line_elements[$(( 3 + deep-1 ))]}";
	if [[ "$target" == "return" ]]; then
	{
		# `! <test> ?= return <value>`: conditional return from the
		# current function. "return" is not a jump target here; it
		# emits the return sequence guarded by the test.
		debug "conditional return";
		do_conditional_return "${code_line_elements[$(( 4 + deep-1 ))]}";
		return;
	}
	fi;
	local target_offset="$( echo "$SNIPPETS" | grep "[^,]*,[^,]*,${target}," | cut -d, -f${SNIPPET_COLUMN_INSTR_OFFSET} )";
	local arguments=(); # TODO implement args
	local arguments_map=();
	# TODO jump or call ?
	# target_offset points at the procedure's jump prologue; +2 skips it
	# to the first body byte (the callable entry). Body-line instr_offsets
	# are anchored at the procedure body start (see the _init_ anchor in
	# parse_code_snippet_instr.sh), so no depth compensation is needed
	# here anymore.
	local instr_bytes="$(jump_if_equal "$(( target_offset + 2 ))" "${instr_offset}" "${arguments:-}" "${arguments_map:-}" )";
	local instr_len="$(echo "${instr_bytes}" | b64cnt)";
	local data_bytes="";
	local data_len=0;
	struct_parsed_snippet \
		"SNIPPET_CALL" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"je" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_len}" \
		"${static_data_offset}" \
		"${data_bytes}" \
		"${data_len}" \
		"${CODE_LINE_B64}" \
		"1";
}


do_conditional_return(){
	# Conditional return: `<cond> ?= return <value>` (old syntax) or
	# `?= <cond> ^ <value>` (new prefix syntax). The value symbol is
	# passed as $1 so both syntaxes share this codegen. The compare
	# emitted by `: <cond> ? a b` leaves the flags live (same mechanism
	# the unconditional `?=` jump relies on), so:
	#   [JNZ after]   test false -> skip the return sequence, continue
	#   [mov rdi <value>; ret]   test true -> return to the caller
	# The value is loaded exactly like do_ret does (mov rdi <value>,
	# plus indirection when the symbol is not hard-coded).
	local value_sym="${1:-}";
	local symbol_data="";
	local symbol_type="";
	local symbol_value="";
	if [[ -n "$value_sym" ]]; then
		symbol_data=$(get_b64_symbol_value "${value_sym}" "${SNIPPETS}");
		symbol_type=$(echo "${symbol_data}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_TYPE});
		symbol_value=$(echo "${symbol_data}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_OUT} | base64 -d | tr -d '\00');
	fi;
	local seq_bytes;
	seq_bytes="$(ret "${symbol_value:-}" "${symbol_type:-}" | xd2b64)";
	local seq_len;
	seq_len=$(echo "${seq_bytes}" | b64cnt);
	# layout: [JNZ after (6 bytes)][return sequence (seq_len bytes)] after:
	local after_offset=$(( instr_offset + 6 + seq_len ));
	local jump_bytes;
	jump_bytes="$(jump_if_not_equal "$after_offset" "$instr_offset")";
	# Emit a SINGLE entry for this source line: the procedure source-line
	# count validation sums the per-entry counts of every entry a line
	# produces (parse_code_snippet.sh innerlines), so one line must emit
	# exactly one entry. The jump and the return sequence are contiguous
	# bytes, so they go in the same instr_bytes.
	struct_parsed_snippet \
		"SNIPPET_CALL" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"jne" \
		"${instr_offset}" \
		"${jump_bytes}${seq_bytes}" \
		"$(( $(echo "${jump_bytes}" | b64cnt) + seq_len ))" \
		"${static_data_offset}" \
		"" \
		"0" \
		"${CODE_LINE_B64}" \
		"1";
}


do_conditional_exec(){
	# `?= <cond> <action>`: prefix conditional execution. <cond> is a
	# test symbol (`: <cond> ? a b`) whose compare leaves the CPU flags
	# live; <action> is the single-line statement to run when <cond>
	# holds. Stage 1 handles single-line actions only; multi-line blocks
	# (`?= <cond> { ... }`) are stage 2 (TODO below).
	#
	# Token layout (deep-aware): `?=` at 0+deep-1, <cond> at 1+deep-1,
	# <action...> starting at 2+deep-1.
	local cond_sym="${second_elem}";
	local action_first="${code_line_elements[$(( 2 + deep-1 ))]}";
	if [[ "$action_first" == "^" ]]; then
	{
		# `?= <cond> ^ <value>`: conditional return.
		local value_sym="${code_line_elements[$(( 3 + deep-1 ))]}";
		debug "conditional exec: return ${value_sym:-} when ${cond_sym}";
		do_conditional_return "${value_sym}";
		return;
	}
	fi;
	# TODO stage 1.5: `?= <cond> : <name> <value>` (conditional define)
	#   and `?= <cond> <fn>` / `?= <cond> ! <fn> ...` (conditional call).
	#   Both need a guarded-region codegen: [Jcc skip][action bytes][skip:],
	#   which requires generating the action's bytes first and wrapping
	#   them. Deferred to keep this increment small and tested.
	# TODO stage 2: `?= <cond> { ... }` multi-line block.
	debug "do_conditional_exec: unsupported action [${action_first}]";
	invalid_code;
}
