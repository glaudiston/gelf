#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash <<-EOF
	./parse_code_line_elements.sh
	./define/do_define.sh
	./get_zero_data_offset.sh
EOF

# parse_snippet given a source code snippet echoes snippet struct to stdout
# allowing a pipeline to read a full instruction or snippet at time;
# it should return a code snippet
parse_snippet()
{
	local ROUND="$1";
	local PH_VADDR_V="$2";
	local INSTR_TOTAL_SIZE="$3";
	local static_data_size="$4"; # full static data length
	local CODE_LINE="$5";
	local SNIPPETS="$6";
	local deep="$7";
	debug "parse_snippet (deep $deep): compiling code line [$CODE_LINE]";
	# Bash issue here. The array parse syntax ( ${CODE_LINE} ) loses spaces.
	# to overcome that I need to write a hack
	local code_line_elements;# =( ${CODE_LINE} );
	# array hack: because ( ${CODE_LINE} ) will trim spaces.
	parse_code_line_elements code_line_elements "$CODE_LINE"
	local first_elem="${code_line_elements[$(( 0 + deep-1 ))]}";
	local second_elem="${code_line_elements[$(( 1 + deep-1 ))]:-}";
	debug "first_elem[$first_elem]; second_elem[$second_elem]"
	local CODE_LINE_XXD=$( echo -n "${CODE_LINE}" | xxd --ps);
	local CODE_LINE_B64=$( echo -n "${CODE_LINE}" | base64 -w0);
	local previous_snippet=$( echo "${SNIPPETS}" | tail -1 );
	local instr_offset;
	instr_offset=$(get_instr_offset "${previous_snippet}");
	# zero_data_offset is the first byte after the instructions
	local zero_data_offset;
	zero_data_offset=$( get_zero_data_offset "$PH_VADDR_V" "$INSTR_TOTAL_SIZE" );
	# static data are the constants stored in the binary
	local static_data_displacement;
	static_data_displacement=$(get_current_static_data_displacement "${SNIPPETS}" "${CODE_LINE_B64}");
	local static_data_offset=$((zero_data_offset + static_data_displacement));
	# dynamic_data_offset are the variables pointers or fixed size variables
	local dynamic_data_offset;
	dynamic_data_offset=$(get_current_dynamic_data_offset "${SNIPPETS}" "${CODE_LINE_B64}");
	local dyn_data_offset="$(( zero_data_offset + static_data_size + dynamic_data_offset))";
	debug "INSTR_TOTAL_SIZE=[$INSTR_TOTAL_SIZE] zero_data_offset=[$(printf 0x%x "$zero_data_offset")]; static_data_offset=[$(printf 0x%x $static_data_offset)] static_data_size=[$(printf "%i 0x%x" $static_data_size $static_data_size)] dynamic_data_offset=[$(printf 0x%x $dyn_data_offset)]"
	debug "first_elem=$first_elem; second_elem=$second_elem;"

	if [ "$CODE_LINE" == "" ]; then
	{
		empty_line;
		return;
	}
	fi;
	if [[ "$first_elem" =~ ^[#] ]]; then # ignoring tabs, starts with pound symbol(#)
	{
		do_comment;
		return;
	}
	fi;
	if [[ "$first_elem" == : ]]; then
	{
		do_define "${INSTR_TOTAL_SIZE}" "${static_data_offset}" "${dyn_data_offset}" "${deep}" "${second_elem}" "$SNIPPETS" "${instr_offset}";
		return
	}
	fi;
	# calls to internal, system or user functions
	if [[ "$first_elem" == ! ]]; then
	{
		do_call;
		return;
	}
	fi;
	if is_valid_hex "${CODE_LINE}"; then
	{
		direct_bytecode;
		return;
	}
	fi;
	if [[ "$first_elem" == "ret" || "$first_elem" == "^" ]]; then
		if (( deep > 0 )); then
			# bare `^ <val>` (or legacy `ret <val>`) inside a function
			# body: emit the return instruction with the same codegen as
			# `! ret <val>` (do_ret -> mov rdi <value>; ret). do_ret reads
			# the symbol id from $third_elem, so map it from $second_elem.
			local third_elem="${second_elem:-}";
			do_ret;
		else
			do_return "$second_elem" "${SNIPPETS}";
		fi;
		return;
	fi;
	if [[ "$first_elem" == "?=" ]]; then
	{
		# `?= <cond> <action>`: prefix conditional execution (stage 1:
		# single-line actions). Dispatched to do_conditional_exec.
		do_conditional_exec;
		return;
	}
	fi;
	invalid_code;
	return;
}

