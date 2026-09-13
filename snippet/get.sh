#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../pragma_once/bash/import_bash.sh";

# snippet_get_fields receives a symbol name and a column to return, reads the snippets from the stdin and print the column to stdout
snippet_get_field(){
	local snippet_type="${1:-}"
	local -n symbol_type="SYMBOL_TYPE_${2:-}"
	local -n symbol_name="${3-}"
	local -n column="SNIPPET_COLUMN_${4-}";
	grep "$snippet_type,$symbol_type,$symbol_name," |
	tail -1 |
	cut -d, -f"$column";
}

