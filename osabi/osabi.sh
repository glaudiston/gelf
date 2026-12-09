#!/usr/bin/env bash

declare -xgA OS_ABI=()
register_os_abi(){
	OS_ABI[$1]=$2
}

