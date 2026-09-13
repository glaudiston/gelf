#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

# parse_code_line_elements returns a base array with all given elements
parse_code_line_elements()
{
	local -n _parse_code_line_elements_var=$1
	local code_line="$2";
	eval "_parse_code_line_elements_var=( $(echo "${code_line}" | tr '\t' '\n' | sed 's/^\(.*\)$/"\1"/g') )";
	#read -d '\t' -ra _parse_code_line_elements_var <<< "${code_line}"
	#encoded_array="$( encode_array_to_b64_csv "${elements[@]}" )"
	#echo -n "${encoded_array}"
}
