#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash <<-EOF
	xd.sh
	gelf_axioms.sh
EOF

# about the functions, I don't really want the {} brackets ...
# but it is easier to parse this way. and to navigate the code using vim
# since I need to read until detect it is closed,
# and without it I will be reading the next line outside the function.

insnip=false;
read_code_snippet()
{
	#local deep="$1"
	local code_line;
	while read -r code_line; do
		echo "$code_line";
		# end of snip
		# TODO it should consider the correct identation(tabs) and definition mark(:)
		if [[ "$(echo -n "$code_line" | xd )" =~ $CLOSE_SNIP_XD$ ]]; then # has closed brackets("}") at end of line
			if [ ! "$insnip" == true ]; then
				return
			fi;
		fi;
	done;
}
