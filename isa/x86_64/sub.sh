#!/bin/bash
set -euo pipefail
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";
import_bash <<-EOF
	./prefix.sh
	./mod_rm.sh
	./../../encoding.sh
	./../../logger/bash/logger.sh
	./../../types.sh
	./multiple_operation.sh
EOF

# SUB
#    28H: SUB with two 8-bit operands.
#    29H: SUB with 32-bit operands (or 64bit registers, depends on ModR/M.
#    2AH: SUB with 8-bit or 16-bit operands.
#    2BH: SUB with 16-bit or 64-bit operands.
#    80H /n: SUB with immediate data and 8-bit operands.
#    81H /n: SUB with immediate data and 16-bit or 32-bit operands.
#    83H /n: SUB with immediate data and sign-extended 8-bit or 32-bit operands.
SUB_ADDR4_rax_rax="482b04d5"; # 48 2b 04 d5: sub rax, [disp32 + rdx*8] (SIB memory operand)
SUB_rsi_rdx="$(prefix rsi rdx | xd2esc)\x29\xf2";
sub(){
	local minuend="$1";
	local subtrahend="$2";
	local p="$(prefix "$minuend" "$subtrahend")";
	if is_8bit_register "$subtrahend"; then
	{
		local opcode1="28";
		if is_8bit_register "$minuend"; then
			opcode2="$(px $((MODRM_MOD_NO_EFFECTIVE_ADDRESS + (minuend << 3) + subtrahend )) $SIZE_8BITS_1BYTE)";
			c="${p}${opcode1}${opcode2}";
			debug "asm: sub $@; # $c";
			echo -n "$c";
			return;
		fi;
		if is_valid_number "$minuend"; then
			local opcode2="34";
			local sib="25";
			local v4=$(px $minuend $SIZE_32BITS_1BYTE);
			c="${p}${opcode1}${opcode2}${sib}${v4}";
			debug "asm: sub $@; # $c";
			echo -n "$c";
			return;
		fi;
	}
	fi;
	if is_valid_number "$subtrahend"; then
	{
		if is_8bit_sint "$subtrahend"; then
		{
			#4883E801          sub rax,byte +0x1
			#48832801          sub qword [rax],byte +0x1
			if is_register "$minuend"; then
				opcode1="83";
				opcode2=$(px $(( 16#e8 + minuend )) "$SIZE_8BITS_1BYTE");
				c="${p}${opcode1}${opcode2}$(px "$subtrahend" "$SIZE_8BITS_1BYTE")";
				debug "asm: sub $1 $2; # $c";
				echo -n "$c";
				return;
			fi;
		}
		fi;
		if is_32bit_sint "$subtrahend"; then
		{
			if is_register "$minuend"; then
				local prefix opcode modrm sib imm32;
				prefix="$p";
				if [[ "$minuend" == rax ]]; then
					opcode="2d";
					modrm="";
				else
					opcode="81";
					modrm=$(px $(( 16#e8 + minuend )) "$SIZE_8BITS_1BYTE");
				fi;
				imm32=$(px "$subtrahend" "$SIZE_32BITS_4BYTES")
				c="${prefix}${opcode}${modrm}${imm32}";
				debug "asm: sub $1 $2; # $c";
				echo -n "$c";
				return;
			fi;
		}
		fi;
	}
	fi;
	if is_64bit_register "$subtrahend"; then
	{
		if is_64bit_register "$minuend"; then
		{
			opcode=29;
			modrm="$(px $(( ${MODRM_MOD_NO_EFFECTIVE_ADDRESS} + (subtrahend << 3) + minuend )) $SIZE_8BITS_1BYTE)";
			c="${p}${opcode}${modrm}";
			debug "asm: sub $@; # $c";
			echo -n "$c";
			return;
		}
		fi;
	}
	fi;
	error not implemented sub $@
}
