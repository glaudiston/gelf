#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";

#shellcheck disable=SC2119
import_bash <<-EOF
	../../logger/bash/logger.sh
	one_byte_operation.sh
EOF

xor(){
	debug "asm: xor $1 $2"
	local op=31;
	one_byte_operation "$op" "$1" "$2";
}
