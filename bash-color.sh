#!/bin/bash
#https://stackoverflow.com/questions/4842424/list-of-ansi-color-escape-sequences#4842446
#\033[38;2;<r>;<g>;<b>m     #Select RGB foreground color
#\033[48;2;<r>;<g>;<b>m     #Select RGB background color
echo -e "\033[48;2;100;44;255mteste\033[0m"
