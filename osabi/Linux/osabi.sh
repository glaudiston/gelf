#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";

import_bash <<-EOF
	../osabi.sh
	./get_arg.sh
	./sys_exec.sh
EOF

declare -xga Linux_OS_ABI=( exit write execve )
register_os_abi Linux Linux_OS_ABI
