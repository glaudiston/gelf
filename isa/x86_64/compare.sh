compare()
{
	local a="$1";
	local b="$2";
	local type_a="$3";
	local type_b="$4";
	debug "compare [$a](type $type_a) and [$b](type $type_b)";
	# types can be hardcoded, static or dynamic
	if [ "${type_a}" == "$SYMBOL_TYPE_HARD_CODED" ]; then
		mov rax "$a";
	fi;
	if [ "${type_b}" == "$SYMBOL_TYPE_HARD_CODED" ]; then
		mov rcx "$b";
	fi;
	if [ "${type_a}" == "$SYMBOL_TYPE_STATIC" ]; then
		mov rax "$a";
	fi;
	if [ "${type_b}" == "$SYMBOL_TYPE_STATIC" ]; then
		mov rcx "$b";
	fi;
	if [ "${type_a}" == "$SYMBOL_TYPE_DYNAMIC_ARGUMENT" ]; then
		mov rax $a;
		mov rax [rax];
		mov rax [rax];
	fi;
	if [ "${type_b}" == "$SYMBOL_TYPE_DYNAMIC_ARGUMENT" ]; then
		# This case was missing: when the SECOND operand is a raw @N
		# argument, rcx was never loaded, so "cmp rax, rcx" compared the
		# first value against garbage (af==af evaluated false). Mirror the
		# type_a DYNAMIC_ARGUMENT case (double dereference) into rcx.
		mov rcx $b;
		mov rcx [rcx];
		mov rcx [rcx];
	fi;
	if [ "${type_a}" == "$SYMBOL_TYPE_DYNAMIC" ]; then
		mov rax "$a";
		mov rax [rax];
	fi;
	if [ "${type_b}" == "$SYMBOL_TYPE_DYNAMIC" ]; then
		mov rcx $b;
		mov rcx [rcx];
	fi;
	if [ "${type_a}" == "$SYMBOL_TYPE_DYNAMIC_STRING" ]; then
		mov rax "$a";
		mov rax [rax];
		mov rax [rax];
	fi;
	if [ "${type_b}" == "$SYMBOL_TYPE_DYNAMIC_STRING" ]; then
		mov rcx $b;
		mov rcx [rcx];
		mov rcx [rcx];
	fi;
	cmp rax rcx;
}
