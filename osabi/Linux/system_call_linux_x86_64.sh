#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";
import_bash <<-EOF
	./sys_exec.sh
	./sys_fstat.sh
	./sys_geteuid.sh
	./sys_open.sh
	./sys_read.sh
	./sys_write.sh
	./get_arg.sh
EOF
