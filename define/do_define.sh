#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../pragma_once/bash/import_bash.sh";

#shellcheck disable=SC2119
import_bash <<-EOF
	../define_code_snippet.sh
	variable.sh
EOF

do_define(){
	local static_data_offset=$1;
	local dyn_data_offset="$2";
	local deep="$3";
	local second_elem="$4";
	local SNIPPETS="$5";
	local instr_offset="$6";
	if [[ "${CODE_LINE_XXD}" =~ .*097b$ ]]; then # check if ends with ":\t{" ... so it's a code snippet function
	{
		define_code_snippet "$static_data_offset" "${dyn_data_offset}" "${second_elem}" "${deep}" "${SNIPPETS}"
		return;
	}
	fi;
	define_variable "${static_data_offset}" "${dyn_data_offset}" "${deep}" "${second_elem}" "${SNIPPETS}" "${instr_offset}";
}

