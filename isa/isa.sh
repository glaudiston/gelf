#!/usr/bin/env bash
#
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../pragma_once/bash/import_bash.sh";

declare -xgA isa_machine_code=( );
declare -xgA isa_machine_class=( );
declare -xg ARCH;
ARCH=$(/usr/bin/env uname -m || printf x86_64)
isa_register(){
	local arch="$1";
	local machine_code="$2";
	local machine_class="$3";
	isa_machine_code[$arch]="$machine_code";
	isa_machine_class[$arch]="$machine_class";
	import_bash "${arch}/bytecode.sh"
}
import_bash "${ARCH}/isa_register.sh"
