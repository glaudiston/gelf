#!/usr/bin/env bash

. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../pragma_once/bash/import_bash.sh";

bit_map(){
	# the idea is to loop for all bits to the point it still worth the replace counting the bit matches (not limited by the byte), create a map on that and replace it... in a loop ... then repeat the process how many times it still compress something. 
	# it will be slow for sure but it will be the extreme way to compress anything without lose data.
	local bm v;
	bit_seq=0;
	while read -r -d '' -n1 v;
	do
		local bits=8;
		for (( bit=0; bit < bits; bit+bit-seq/2 )); do
			if (( v & bit_seq == bit_seq)); then
				(( bm[bit_seq]+=1 ));
			fi;
			if [[ ${#bit_seq} -gt $cur_bits ]]; then
				:
			fi;
		done;
	done;
}

bit_unmap(){
	:
}

compress(){
	local input;
	input=$(cat);
	echo "input: ${#input} bytes == $(( ${#input} * 8 )) bits";
	printf %s "$input" | bit_map;
	local c v n=0 i=0 b=0;
	printf %s "$input" |
		while read -r -d '' -n1 v;
	do
		:
		printf -v c %i "'$v"
		n=$(( (n<<8) + c ))
		if ((( ++i % 8 == 0) && i > 1)); then
			((++b));
			printf "%s\n" "$n"
			n=0
		fi
	done
	printf "%s\n" "$n"
}

decompress(){
	local f=20;
	fm[1]=2
	local fm=( [f]=0 )
	local n=$1
	local v;
	while (( n > 0 )); 
	do
	{
		v=$(factorial $f)
		v=$(( v ** 8 ))
		if (( v > n )); then
		{
			(( f-- ));
			continue
		}
		fi
		(( n-=v )) || true
		(( fm[f]+=1 ))
	}
	done
	v=$(
	for k in "${!fm[@]}";
	do
		printf '$(factorial %i) * %i + ' "$k" "${fm[k]}"
	done;
	printf %i 0
	)
	echo "$v"
}

#x=(factorial 2) * 2 + (factorial 5) * 4 + (factorial 7) * 3 + (factorial 8) * 4 + (factorial 9) * 7 + (factorial 10) * 9 + (factorial 11) * 3 + (factorial 12) * 6 + (factorial 13) * 2 + (factorial 14) * 14 + (factorial 15) * 5 + (factorial 16) * 7 + (factorial 17) * 15 + (factorial 18) * 5 + (factorial 19) * 2 + (factorial 20) * 2
#x=f(a)*b+f(c)*d
