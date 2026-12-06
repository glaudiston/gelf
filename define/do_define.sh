#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../pragma_once/bash/import_bash.sh";

#shellcheck disable=SC2119
import_bash <<-EOF
	../define_code_snippet.sh
	./variable.sh
EOF

do_define(){
	local INSTR_TOTAL_SIZE=$1;
	local static_data_offset=$2;
	local dyn_data_offset=$3;
	local deep=$4;
	local second_elem="$5";
	local SNIPPETS="$6";
	local instr_offset="$7";
	if [[ "${CODE_LINE_XXD}" =~ .*097b$ ]]; then # check if ends with ":\t{" ... so it's a code snippet function
	{
		define_code_snippet "${INSTR_TOTAL_SIZE}" "${instr_offset}" "$static_data_offset" "${dyn_data_offset}" "${second_elem}" "${deep}" "${SNIPPETS}"
		return;
	}
	fi;
	define_variable "${static_data_offset}" "${dyn_data_offset}" "${deep}" "${second_elem}" "${SNIPPETS}" "${instr_offset}";
}

