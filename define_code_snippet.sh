#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

define_code_snippet(){
	local static_data_offset=$1
	local dyn_data_offset=$2
	local second_elem=$3
	local deep=$4;
	local SNIPPETS=$5;
	# TODO add identation validation
	#
	# TODO prepend a jump move over the end of this snippet, so this code will be executed only if a explicit goto or call is requested.
	local new_snippet
	new_snippet="$(parse_code_snippet "$SNIPPETS" "${static_data_offset}" "${dyn_data_offset}" "${second_elem}" "$deep")";
	#local snippet_name;
	# snippet_name=$(echo "$new_snippet" | cut -d, -f${SNIPPET_COLUMN_SUBNAME})
	if [ "$SNIPPETS" == "" ]; then
		SNIPPETS="$new_snippet";
	else
		SNIPPETS="$( echo -e "$SNIPPETS\n$new_snippet")";
	fi;
	echo "$new_snippet";
}

