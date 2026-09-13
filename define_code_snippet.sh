define_code_bloc(){
	local static_data_offset=$1
	# TODO add identation validation
	#
	# TODO prepend a jump move over the end of this bloc, so this code will be executed only if a explicit goto or call is requested.
	new_bloc="$(parse_code_bloc "$SNIPPETS" "${static_data_offset}" "${dyn_data_offset}" "${second_elem}" "$deep")";
	local bloc_name=$(echo "$new_bloc" | cut -d, -f${SNIPPET_COLUMN_SUBNAME})
	if [ "$SNIPPETS" == "" ]; then
		SNIPPETS="$( echo "$new_bloc")";
	else
		SNIPPETS="$( echo -e "$SNIPPETS\n$new_bloc")";
	fi;
	echo "$new_bloc";
}

