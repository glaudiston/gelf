define_variable_from_test()
{
	#   defines a new symbol based on a boolean condition
	#
	# gelf_test_value_immediate: compare() moves non-dynamic operands as
	# immediates (mov rax/rcx <value>). Hardcoded string constants appear
	# in source as base64 (e.g. Cg== for newline), so a non-numeric value
	# is decoded to its first byte as a decimal number; numeric values
	# (integers, addresses) pass through untouched.
	gelf_test_value_immediate(){
		local v="$1";
		if [[ "$v" =~ ^-?[0-9]+$ ]]; then
			printf '%s' "$v";
			return;
		fi;
		# Decode to the first byte and take its hex directly (a raw byte
		# such as a newline cannot survive command substitution, and awk
		# %d does not parse hex strings — use bash arithmetic).
		local hex;
		hex=$(printf '%s' "$v" | base64 -d 2>/dev/null | head -c 1 | xxd -p -l 1);
		if [ -z "$hex" ]; then
			hex=$(printf '%s' "$v" | head -c 1 | xxd -p -l 1);
		fi;
		if [ -z "$hex" ]; then
			printf '0';
			return;
		fi;
		printf '%d' "$(( 16#$hex ))";
	}
	local field_a="${code_line_elements[$(( 3 + deep-1 ))]}";
	local field_data_a=$(get_b64_symbol_value "${field_a}" "${SNIPPETS}")
	local field_a_addr=$(echo "$field_data_a" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_ADDR})
	local field_type_a=$(echo "${field_data_a}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_TYPE});
	local field_a_v=$(echo "${field_data_a}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_OUT} | base64 -d)
	local field_b="${code_line_elements[$(( 4 + deep-1 ))]}";
	local field_data_b=$(get_b64_symbol_value "${field_b}" "${SNIPPETS}");
	local field_b_addr=$(echo "$field_data_b" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_ADDR})
	local field_type_b=$(echo "${field_data_b}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_TYPE});
	local field_b_v=$(echo "${field_data_b}" | cut -d, -f${B64_SYMBOL_VALUE_RETURN_OUT} | base64 -d)
	if [ "${1:-}" == string ]; then {
		# String tests compare contents: pointer-slot symbols (e.g. the
		# <b byte buffer) need two dereferences (DYNAMIC_STRING path in
		# compare) to reach the data. Only dynamic sides qualify —
		# hard-coded/static values are immediates, and dereferencing
		# them (mov rcx [10]) would crash.
		if [ "$field_type_a" == "$SYMBOL_TYPE_DYNAMIC" ] || [ "$field_type_a" == "$SYMBOL_TYPE_DYNAMIC_ARGUMENT" ]; then
			field_type_a=$SYMBOL_TYPE_DYNAMIC_STRING;
		fi;
		if [ "$field_type_b" == "$SYMBOL_TYPE_DYNAMIC" ] || [ "$field_type_b" == "$SYMBOL_TYPE_DYNAMIC_ARGUMENT" ]; then
			field_type_b=$SYMBOL_TYPE_DYNAMIC_STRING;
		fi;
	}
	fi;
	local instr_bytes=$(compare "$(gelf_test_value_immediate "${field_a_v:-0}")" "$(gelf_test_value_immediate "${field_b_v:-0}")" "$field_type_a" "$field_type_b" | xd2b64)
	local instr_len=$(echo "$instr_bytes" | b64cnt);
	local data_bytes="";
	local data_len=0;
	struct_parsed_snippet \
		"SYMBOL_TABLE" \
		"${SYMBOL_TYPE_PROCEDURE}" \
		"${symbol_name}" \
		"${instr_offset}" \
		"${instr_bytes}" \
		"${instr_len}" \
		"${static_data_offset}" \
		"${data_bytes}" \
		"${data_len}" \
		"${CODE_LINE_B64}" \
		"1";
	return;
}
