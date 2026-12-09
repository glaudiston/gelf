#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

#shellcheck disable=SC2119
import_bash <<-EOF
	parse_code_snippet_instr.sh
	struct_parsed_snippet.sh
	sys.read.sh
EOF

parse_code_snippet(){
	local \
		INSTR_TOTAL_SIZE=$1 \
		SNIPPETS=$2 \
		instr_offset=$3 \
		static_data_offset=$4 \
		dyn_data_offset=$5 \
		second_elem=$6 \
		deep=$7 \
		current_addr jump_bytecode_len instr_size data_size default_jump_size \
		instr_bytes="" data_bytes="" snippet_preview;
	# jump is a dynamic instr, it can change size based on how far is the target. We defaults to 5 and at the end if the size does not match, we update it and redo the calculation to update the addresses
	((
		current_addr=PH_VADDR_V+INSTR_TOTAL_SIZE,
		default_jump_size=2,
		jump_bytecode_len=default_jump_size,
		instr_size=0,
		data_size=0,
	1 ));
	SNIPPET_NAME="$second_elem";
	code_snippet="$(echo "${CODE_LINE}"; sys.read "${deep}")";
	snippet_outer_code_b64="$(echo -n "${code_snippet}" | base64 -w0 )";
	snippet_preview="$(struct_parsed_snippet \
		"PROCEDURE_TABLE" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"${SNIPPET_NAME}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_size}" \
		"${static_data_offset}" \
		"${data_bytes}" \
		"${data_size}" \
		"" \
		"0";
	)";
	printf -v SNIPPETS "%s" "${SNIPPETS}\n${snippet_preview}";
	recursive_parse=$(parse_code_snippet_instr "${INSTR_TOTAL_SIZE}" "$SNIPPETS" "$(( instr_offset + jump_bytecode_len ))" "${dyn_data_offset}" "${static_data_size}" "${deep}" "${code_snippet}");
	SNIPPETS=$1;
	instr_bytes=$(echo "$recursive_parse"  |
		cut -d, -f"$SNIPPET_COLUMN_INSTR_BYTES"
	);
	local innerlines;
	innerlines="$(echo "$recursive_parse"  |
		cut -d, -f"$SNIPPET_COLUMN_SOURCE_LINES_COUNT" |
		awk '{s+=$1}END{print s}'
	)";
	local snippet_source_lines_count=$(( innerlines +2 ))
	local snippet_dependencies;
	snippet_dependencies="$(echo "$recursive_parse"  |
		cut -d, -f"$SNIPPET_COLUMN_DEPENDENCIES" | 
		tr "," "\n" | sort | uniq | sed '/^$/d' | tr '\n' ',' | sed 's/,$//g';
	)";
	local instr_size_sum;
	instr_size_sum="$( echo "${instr_bytes}" |
		b64cnt |
		awk '{s+=$1}END{print s}';
	)";
	# so we will try until it stop changing the instr size.
	local target_addr=$((current_addr + jump_bytecode_len + instr_size_sum));
	local jump_bytecode="";
	target_addr=$((current_addr + instr_size_sum));
	jump_bytecode=$(jump "$target_addr" "$current_addr" | xd2b64);
	jump_bytecode_len=$(echo "$jump_bytecode" | b64cnt);
	if (( "$jump_bytecode_len" != default_jump_size )); then
		debug "the jump size is ${jump_bytecode_len}"
		# Re-emit the preview entry with the body bytes measured in this
		# first pass so call sites resolved during the re-parse see the
		# real instruction length: get_jmp_size returns 5 for bodies larger
		# than 127 bytes instead of 2, matching the final jump prologue.
		local preview_body_b64;
		preview_body_b64="$(echo "$instr_bytes" | tr -d '\n')";
		snippet_preview="$(struct_parsed_snippet \
			"PROCEDURE_TABLE" \
			"${SYMBOL_TYPE_PROCEDURE}" \
			"${SNIPPET_NAME}" \
			"${instr_offset}" \
			"${preview_body_b64}" \
			"$(echo "$preview_body_b64" | b64cnt)" \
			"${static_data_offset}" \
			"${data_bytes}" \
			"${data_size}" \
			"" \
			"0")";
		SNIPPETS="$(echo -en "${SNIPPETS}\n${snippet_preview}")";
		recursive_parse=$(parse_code_snippet_instr "${INSTR_TOTAL_SIZE}" "${SNIPPETS}" "$((instr_offset + jump_bytecode_len))" "${dyn_data_offset}" "${static_data_size}" "${deep}" "${code_snippet}"); # parse again with the correct instruction displacement because jump instr size can change over the snippet size
	else
		SNIPPETS="$(echo -en "${SNIPPETS}\n${snippet_preview}")";
	fi;
	SNIPPETS="$1";
	instr_bytes=$(echo "$recursive_parse"  |
		cut -d, -f"$SNIPPET_COLUMN_INSTR_BYTES"
	);
	instr_size_sum=$((instr_size_sum + jump_bytecode_len));
	instr_bytes="${jump_bytecode}${instr_bytes}";
	local data_bytes;
	data_bytes="$(echo "$recursive_parse"  |
		cut -d, -f"$SNIPPET_COLUMN_DATA_BYTES" )"
	local data_bytes_sum;
	data_bytes_sum=$( echo "${data_bytes}" |
		b64cnt |
		awk '{s+=$1}END{print s}'
	);
	local snippet_usage_count=0;
	local snippet_return="";
	out=$(struct_parsed_snippet \
		"PROCEDURE_TABLE" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"${SNIPPET_NAME}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_size_sum}" \
		"${static_data_offset}" \
		"${data_bytes}" \
		"${data_bytes_sum}" \
		"${snippet_outer_code_b64}" \
		"${snippet_source_lines_count}" \
		"${snippet_usage_count}" \
		"${snippet_return}" \
		"${snippet_dependencies}";
	);
	echo "$out";
}

