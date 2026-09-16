#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../pragma_once/bash/import_bash.sh";

# call procedure
# Intel Ref: Table B-15.
#
# CALL – Call Procedure (in same segment)
#  direct 1110 1000 : displacement32
#  register indirect 0100 WR00w 1111 1111 : 11 010 reg
#  memory indirect 0100 W0XB w 1111 1111 : mod 010 r/m
# CALL – Call Procedure (in other segment)
#  indirect 1111 1111 : mod 011 r/m
#  indirect 0100 10XB 0100 1000 1111 1111 : mod 011 r/m
function call_procedure()
{
	local target="$1";
	local current="$2";
	#if [[ $# -lt 3 ]]; then
	#	backtrace >&2
	#fi;
	local args_type="${3-}";
	local retval_addr="${4-}";
	local code="";
	stack_mng=$({
		push rbp; # save previous base stack pointer;
		mov rbp rsp; # set new base stack pointer
	});
	stack_mng_size=$(xcnt<<<"$stack_mng")
	printf %s "$stack_mng";
	current=$(( current + stack_mng_size ));
	if [[ "$args_type" == "$SYMBOL_TYPE_ARRAY" ]]; then
		array_code="$(mov r15 16)"; # r15+rsp to ignore the return addr and the rbp when parsing args
		code="${code}${array_code}";
		array_code_size="$(xcnt<<<"$array_code")";
		current=$((current + array_code_size)); # append current bytecode size
		printf %s "$code";
	fi;
	# call procedure (in same segment)
	# we don't have a short call in x64.
	# direct has a 32bit displacement to receive the near relative address

	debug "calling: target:[$target], current:[${current}]"
	local opcode_size=1;
	local displacement_bits=32; # 4 bytes
	local call_near_size=$(( opcode_size + displacement_bits / 8 )); # 5 bytes
	local relative=$(( target - current - call_near_size ));
	if [ "$(( (relative >= - ( 1 << ( displacement_bits -1 ) )) && (relative <= ( 1 << ( displacement_bits -1) ) -1) ))" -eq 1 ]; then
		local opcode_call_near="e8"; #direct call with 32bit displacement
		local near_addr_v;
		near_addr_v="$(px "$relative" "$SIZE_32BITS_4BYTES")"; # call addr
		printf %s "${opcode_call_near}${near_addr_v}";
		if [ "$retval_addr" != "" ]; then
			#mov "(rdi)" rdi;
			mov "[$retval_addr]" rdi;
		fi;
		pop rbp;
		debug "jump using call near to $near_addr_v"
		return;
	fi;
	error "call not implemented for this address size: current: $current, target: $target, relative: $relative";

	#FAR_CALL="9a";
	#local modrm_opcode;
	#modrm_opcode="$(one_byte_op_map_idx sub)"
	#MODRM="$(px $(( MODRM_MOD_NO_EFFECTIVE_ADDRESS | modrm_opcode | rsp )) "$SIZE_8BITS_1BYTE")";
	#addr="$(( 16#000100b8 ))"
	BYTES="e8${CALL_ADDR}";
	printf %s "${BYTES}";
	if [ "$retval_addr" != "" ]; then
		#mov "(rdi)" rdi;
		mov "[$retval_addr]" rdi;
	fi;
}

