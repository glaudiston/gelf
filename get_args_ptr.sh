#!/usr/bin/env bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash ./snippet/get.sh

declare -xg ARGS_MMAP_SYMBOL_NAME="_INTERNAL_ARGS_MMAP"
# get_args_ptr recover the allocated address where the arguments should be stored
get_args_ptr()
{
	local snippets="$1";
	echo "$snippets" | snippet_get_field SYMBOL_TABLE DYNAMIC ARGS_MMAP_SYMBOL_NAME DATA_OFFSET
}
