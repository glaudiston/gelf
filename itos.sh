i2s(){
	a="$1";
	b="$(( a % 10 ))";
	a=$(( (a - b) / 10 ));
	printf "%x" "$(( b + 16#30 ))";
	if [ "$a" -gt 0 ]; then
		i2s $a
	fi;
}
l=$(echo "scale=0;l($1)" | bc -l);
i2s $1
