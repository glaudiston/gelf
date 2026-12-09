#!/bin/bash

declare -xg SIZE_8BITS_1BYTE=1
declare -xg SIZE_16BITS_2BYTES=2
declare -xg SIZE_32BITS_4BYTES=4
declare -xg SIZE_64BITS_8BYTES=8

declare -xg Elf64_Half="$SIZE_16BITS_2BYTES";
declare -xg Elf64_Word="$SIZE_32BITS_4BYTES";
declare -xg Elf64_Xword="$SIZE_64BITS_8BYTES";
declare -xg Elf64_Addr="$SIZE_64BITS_8BYTES";
declare -xg Elf64_Off="$SIZE_64BITS_8BYTES";

declare -xg SYMBOL_TYPE_HARD_CODED=0;
# Used for constants hardcoded like STDOUT, STDERR and any other values known at build time.
declare -xg SYMBOL_TYPE_STATIC=1;
# Runtime variables stored at memory. Unable to recover the address at built time.
declare -xg SYMBOL_TYPE_DYNAMIC=2; # like args with integers
declare -xg SYMBOL_TYPE_DYNAMIC_ARGUMENT=3; # like args with pointers to string
declare -xg SYMBOL_TYPE_DYNAMIC_STRING=4;
declare -xg SYMBOL_TYPE_ARRAY=5;
# Values Stored at processor register fields.
declare -xg SYMBOL_TYPE_REGISTER=6;
# Instructions stored
declare -xg SYMBOL_TYPE_PROCEDURE=7;
# system calls that can return values into variables
declare -xg SYMBOL_TYPE_SYSCALL=8;
# receives the type as first argument
# and the value as second argument
# and return the hex string representation
# using the current endianess
print_with_type()
{
	printEndianValue "${2}" "${1}";
}

print_Elf64_Half()
{
	print_with_type Elf64_Half "$1"
}
