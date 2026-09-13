#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

# shellcheck disable=SC2119
import_bash <<-EOF
	elf/get_section_headers_count.sh
	parse_round.sh
	elf/get_program_segment_headers.sh
	get_ph_vaddr_v.sh
	elf_fn.sh
EOF

parse_code_snippet_instr(){
	local dyn_data_offset="$1"
	local static_data_size="$2";
	local symbol_name='_init_';
	local instr_bytes instr_len
	instr_bytes=$(init_snippet);
	instr_len=$(echo "$instr_bytes" | b64cnt);
	local data_bytes="";
	local data_len=0;
	struct_parsed_snippet \
		"INSTRUCTION" \
		"${SYMBOL_TYPE_PROCEDURE} "\
		"${symbol_name}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_len}" \
		"${dyn_data_offset}" \
		"${data_bytes}" \
		"${data_len}" \
		"" \
		"0";
	instr_offset=$(( instr_offset + instr_len ));
	snippet_inner_code="$(
		echo "${code_snippet}" |
		awk 'NR>2 {print prev}; {prev=$0};' |
		base64 -w0
	)";
	local insideSnips="";
	debug "snippet_inner_code:\n${snippet_inner_code}"
	echo "${snippet_inner_code}" |
		base64 -d | while read -r l; do
			debug "parse_code_snippet_instr: source line: deep 1; source: $l";
			local parsedLine;
			parsedLine=$(echo -n "$l" | parse_snippets "${ROUND}" "${PH_VADDR_V}" "${INSTR_TOTAL_SIZE}" "${static_data_size}" "$(echo -e "$SNIPPETS\n${insideSnips}\n")" "$deep")
			insideSnips=$(echo -en "${insideSnips}\n${parsedLine}\n")
			echo "${parsedLine}"
			debug "parse_code_snippet_instr: deep: $deep; insideSnips=[${insideSnips}]";
		done;
}

