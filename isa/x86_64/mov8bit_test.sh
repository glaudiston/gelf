#!/bin/bash
# Regression test: 8-bit reg-reg mov (e.g. `mov sil, al`).
#
# These encodings need the REX prefix (0x40) plus opcode 0x88 (MOV r/m8, r8).
# Without REX, registers like sil/dil/spl/bpl and the r8b..r15b family encode
# wrong (or alias the legacy al/cl/dl/bl operands), which broke integer-to-
# string conversion digit storage. Golden comparison against nasm for every
# 8-bit register pair.
set -euo pipefail

. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";
import_bash <<-EOF
	./test_asm.sh
	./bytecode.sh
EOF

set_r2()
{
	local v1=$1;
	local v2=${r_8[$2]};
	test_op_reg_reg mov "$v1" "$v2";
}

set_r1()
{
	local v1="${r_8[$1]}";
	iterate 0 "[ \$1 -lt ${#r_8[@]} ]" "set_r2 $v1";
}

run(){
	import_bash <<-EOF
		./registers.sh
		./mov.sh
		./test_asm.sh
		./../../fsh/fsh.sh
	EOF
	iterate 0 "[ \$1 -lt ${#r_8[@]} ]" set_r1;
}
run