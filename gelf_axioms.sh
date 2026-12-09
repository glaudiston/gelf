#!/usr/bin/env bash

source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/pragma_once/bash/import_bash.sh";
import_bash xd.sh

declare -xg DEFINE=':'
declare -xg INDENT="\t"
declare -xg FIELD_SEPARATOR="\t"
declare -xg CLOSE_SNIP='}';
declare -xg CLOSE_SNIP_XD;
CLOSE_SNIP_XD="$( printf %s "$CLOSE_SNIP" | xd)";
