#!/usr/bin/env bash

. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";

import_bash ./write_elf.sh
import_bash ./elf_constants.sh
import_bash ./get_ph_vaddr_v.sh

get_zero_data_offset()
{
	local PH_VADDR_V="$1";
	local INSTR_TOTAL_SIZE="$2";
	echo $(( PH_VADDR_V + EH_SIZE + PH_SIZE + INSTR_TOTAL_SIZE ));
}
