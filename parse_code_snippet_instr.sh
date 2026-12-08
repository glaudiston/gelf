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
	local \
		INSTR_TOTAL_SIZE=$1 \
		SNIPPETS=$2 \
		instr_offset=$3 \
		dyn_data_offset="$4" \
		static_data_size="$5" \
		deep=$6 \
		code_snippet=$7 \
		symbol_name='_init_' \
		instr_bytes instr_len \
		data_bytes="" data_len=0;
	instr_bytes=$(init_snippet);
	instr_len=$(echo "$instr_bytes" | b64cnt);
	debug parse_code_snippet_instr
	# The _init_ entry anchors the body lines' instr_offset: each line's
	# offset is derived from the last entry (get_instr_offset). Without it
	# the first body line anchors to whatever precedes the procedure and
	# lands on the jmp prologue instead of the first body byte, shifting
	# every relative call/jump target inside the body by jmp_size.
	local init_entry;
	init_entry="$(struct_parsed_snippet \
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
		"0")";
	echo "$init_entry";
	SNIPPETS="$(echo -en "${SNIPPETS}\n${init_entry}\n")";
	instr_offset=$(( instr_offset + instr_len ));
	local insideSnips="";
	debug "code_snippet=[$code_snippet]"
	echo "${code_snippet}" |
		awk 'NR>2 {print prev}; {prev=$0};' |
		while read -r l; do
			debug "parse_code_snippet_instr: source line: deep 1; source: $l";
			local parsedLine;
			parsedLine=$(echo -n "$l" | parse_snippets "${ROUND}" "${PH_VADDR_V}" "${INSTR_TOTAL_SIZE}" "${static_data_size}" "$(echo -e "$SNIPPETS\n${insideSnips}\n")" "$deep")
			insideSnips=$(echo -en "${insideSnips}\n${parsedLine}\n")
			echo "${parsedLine}"
			debug "parse_code_snippet_instr: deep: $deep; insideSnips=[${insideSnips}]";
		done;
}

