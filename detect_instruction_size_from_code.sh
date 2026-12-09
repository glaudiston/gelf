#!/bin/bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash <<-EOF
	./struct_parsed_snippet.sh
	./logger/bash/logger.sh
EOF

#
# detect_instruction_size_from_code should return the bytes used by the instructions code bloc.
# That includes NONE OF the data section (string table, the elf and program headers
detect_instruction_size_from_code()
{
	debug "detect_instruction_size_from_code $1"
	if [ -e "$1" ]; then
		cat "$1" | grep -E "^(INSTRUCTION|SNIPPET_CALL|SYMBOL_TABLE|PROCEDURE_TABLE)," |
		cut -d, -f"${SNIPPET_COLUMN_INSTR_LEN}" |
		awk '{s+=$1}END{print s}'
	fi;
}

