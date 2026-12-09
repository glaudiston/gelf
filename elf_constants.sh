#!/bin/bash
# ELF GLOBAL CONSTANTS

# ELF HEADER CONSTANTS
declare -xg ELFMAG="7f454c46"; 	# ELF Index Magic 4 bytes, positions form 0 to 3 (0x7f + ELF)

# this are elf contants based on /usr/include/elf
declare -xg EH_SIZE=64 # ELF File Header Size: 0x40, 1<<6
declare -xg PH_SIZE=56 # Program Section Header: 0x38
declare -xg SH_SIZE=64 # Section Header

# ELF PROGRAM SECTION HEADER CONSTANTS
# PH_TYPE Program Header Type
declare -xg PT_LOAD=1 # Loadable program segment
# PH_FLAGS Program Header Flags
declare -xg PF_X=$(( 1 << 0 )) # executable
declare -xg PF_W=$(( 1 << 1 )) # writable
declare -xg PF_R=$(( 1 << 2 )) # readable
