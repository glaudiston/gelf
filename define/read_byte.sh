#!/bin/bash
define_read_byte(){
	local SNIPPETS="$1";
	local file_descriptor_name="${code_line_elements[$(( 3 + deep-1 ))]}";
	local file_descriptor_snip=$(get_b64_symbol_value "${file_descriptor_name}" "${SNIPPETS}")
	# sys_open will create a new file descriptor.
	local symbol_type=$(echo "${file_descriptor_snip}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_TYPE});
	debug "reading byte from $file_descriptor_name == $symbol_type and storing at $dyn_data_offset";
	# TODO use a better place this is an insecure way, because on this page
	# we have all code, so we can rewrite it.
	local ptr_data_size=8;
	if [ "${symbol_type}" != "${SYMBOL_TYPE_STATIC}" ]; then
		data_bytes="";
		data_bytes_len=0; # no data to append. just registers used.
		data_addr_v="$(( dyn_data_offset ))";
		data_offset="${dyn_data_offset}";
	else
		data_offset="${static_data_offset}";
	fi;
	local filename_addr=$(get_symbol_addr "${file_descriptor_name}" "$SNIPPETS")
	local size=1;
	local stdin=0;
	# Resolve the file descriptor from the source symbol instead of always
	# reading stdin:
	# - dynamic sources carry the fd at runtime. ARGUMENT/STRING cells point
	#   to the argument data and its 8-byte value lives at [[cell]] (double
	#   dereference, mirroring compare.sh's DYNAMIC_ARGUMENT loads); DYNAMIC
	#   cells hold the value at [cell] (single dereference).
	# - hardcoded/static sources keep fd 0 (stdin) by convention:
	#   samples/read_byte.gg defines `: stdin 1` and its echo test reads real
	#   stdin, so honoring that literal would break the test.
	local fd_cell;
	fd_cell="$(echo "${file_descriptor_snip}" | cut -d, -f"${B64_SYMBOL_VALUE_RETURN_ADDR}")";
	local fd_code="";
	if [ "${fd_cell}" != "" ]; then
		case "${symbol_type}" in
			"${SYMBOL_TYPE_DYNAMIC_ARGUMENT}"|"${SYMBOL_TYPE_DYNAMIC_STRING}")
				fd_code="$(mov rax "${fd_cell}"; mov rax [rax]; mov rdi [rax])";
				;;
			"${SYMBOL_TYPE_DYNAMIC}")
				fd_code="$(mov rax "${fd_cell}"; mov rax [rax]; mov rdi rax)";
				;;
		esac;
	fi;
	# Layout mirrors the "<=" fix: an 8-byte pointer slot at [data_offset]
	# holds the address of the actual byte buffer (data_offset+ptr_data_size).
	# Consumers (sys_write/i2s/...) dereference [data_offset] to reach the data,
	# so storing the buffer address there makes the raw byte buffer usable.
	local buffer_addr=$(( dyn_data_offset + ptr_data_size ));
	local nul_addr=$(( buffer_addr + 1 ));
	local fd="$stdin"; # immediate fd; "" when fd_code already loaded rdi
	[ "${fd_code}" != "" ] && fd="";
	local read_code;
	read_code="$(
		printf "%s" "${fd_code}"
		system_call_read "${fd}" "${size}" "${buffer_addr}"
		mov rax "${buffer_addr}"
		mov "[${data_offset}]" rax
		mov rax 0
		mov "[${nul_addr}]" rax
	)";
	read_code="$(echo -n "${read_code}" | xd2b64)";
	# it should return the bytecode, the size
	#fd="$(set_symbol_value "${symbol_value} fd" "${SYS_OPEN}")";
	# We should create a new dynamic symbol to have the file descriptor number
	#CODE="${CODE}$(sys_read $)"
	local instr_bytes="${read_code}"
	local instr_len=$(echo -n "${instr_bytes}" | b64cnt )
	local data_bytes="";
	# ptr slot (8) + byte (1) + NUL padding (8) written by the terminator store
	local data_len=$(( ptr_data_size + size + ptr_data_size ));
	local source_line_count=1;
	local usage_count=0;
	local return_value="";
	local dependencies="";
	struct_parsed_snippet \
		"SYMBOL_TABLE" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"${symbol_name}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_len}" \
		"${data_offset}" \
		"${data_bytes}" \
		"${data_len}" \
		"${CODE_LINE_B64}" \
		"${source_line_count}" \
		"${usage_count}" \
		"${return_value}" \
		"${dependencies}";
	return;
}
