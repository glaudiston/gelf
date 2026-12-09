#!/usr/bin/env bash

. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash ./get_args_ptr.sh
# ensure_args_ptr is called when we do use arguments;
# on first use it calls mmap to allocate memory and creates a
# snippet to store the memory address dinamically set by sys_mmap
ensure_args_ptr()
{
	debug "ensure_args_ptr begin: $0 $1 $2 $3"
	local snippets="${1:-}";
	local dyn_data_offset="$2";
	local instr_offset=$3;
	local args_ptr;
	args_ptr=$(get_args_ptr "$snippets")
	if [ "$args_ptr" != "" ]; then
		debug "args_ptr not empty: return $args_ptr;"
		return;
	fi;
	local snippet_type="${SYMBOL_TYPE_DYNAMIC}";
	local snippet_name="${ARGS_MMAP_SYMBOL_NAME}";
	local data_offset;
	data_offset="${dyn_data_offset}";
	local instr_bytes;
	instr_bytes="$(sys_mmap "$PAGESIZE" "" "$data_offset"|xd2b64)";
	local instr_size;
	instr_size="$(echo "$instr_bytes" | b64cnt)"
	local data_bytes="";
	local data_bytes_len="8";
	local snippet_outer_code_b64;
	snippet_outer_code_b64="$(echo -n "builtin..args_mmap" | base64 -w0)";
	local snippet_source_lines_count="0";
	local snippet_usage_count="0";
	local snippet_return="";
	local snippet_dependencies="";
	struct_parsed_snippet \
		"SYMBOL_TABLE" \
		"${snippet_type}" \
		"${snippet_name}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_size}" \
		"${data_offset}" \
		"${data_bytes}" \
		"${data_bytes_len}" \
		"${snippet_outer_code_b64}" \
		"${snippet_source_lines_count}" \
		"${snippet_usage_count}" \
		"${snippet_return}" \
		"${snippet_dependencies}";

	debug "ensure_args_ptr done"
}
