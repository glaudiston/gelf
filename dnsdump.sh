#!/bin/bash

echo Open a file descriptor for UDP communication
exec 3<>/dev/udp/8.8.8.8/53

echo Resolve www.glaudiston.dev using DNS query over UDP
echo -n -e "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x09glaudiston\x03dev\x00\x00\x01\x00\x01" >&3

echo Dump the response in hex using xxd
timeout 3 xxd -p -c 16 <&3 &

echo Close the file descriptor
exec 3>&-
