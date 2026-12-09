#!/usr/bin/env bash

get_ph_vaddr_v(){
	local PH_VADDR_V;
	read -r PH_VADDR_V < <(./ph_vaddr_v)
	if [ "$PH_VADDR_V" == "" ]; then
		# mmap_min_addr kernel config says where is the minimum valid segment to load the elf
		read -r PH_VADDR_V</proc/sys/vm/mmap_min_addr
	fi;
	if [ "$PH_VADDR_V" == "" ]; then
		PH_VADDR_V=$(( 1 << 16 )); # 64KiB
	fi;
	echo -n "$PH_VADDR_V";
}

