#!/bin/bash
# Masked AWS Access Key ID (AKIA/ASIA, 20 chars) plaintext credential trace scanner
# Never outputs raw keys; emits PATH=<path>\tLINE=<line>\tTYPE=<type>\tVALUE=<masked>
set -u
export LC_ALL=C
MAX_SIZE=5242880

scan_one() {
    local f=$1
    [ -f "$f" ] && [ -r "$f" ] || return 0
    local sz
    sz=$(stat -Lc '%s' -- "$f" 2>/dev/null) || return 0
    [ "$sz" -le "$MAX_SIZE" ] || return 0
    awk -v src="$f" '
        {
            line = $0; pos = 1
            while (match(substr(line, pos), /(^|[^A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}([^A-Z0-9]|$)/)) {
                seg = substr(line, pos + RSTART - 1, RLENGTH)
                if (index(seg, "AKIA") > 0) {
                    printf "PATH=%s\tLINE=%d\tTYPE=AWS_ACCESS_KEY_ID_LONG_TERM\tVALUE=AKIA****************\n", src, FNR
                } else {
                    printf "PATH=%s\tLINE=%d\tTYPE=AWS_ACCESS_KEY_ID_TEMPORARY\tVALUE=ASIA****************\n", src, FNR
                }
                pos += RSTART + RLENGTH - 1
            }
        }
    ' "$f" 2>/dev/null
}

for candidate in /etc/environment /etc/aws/credentials /root/.aws/credentials /home/*/.aws/credentials /root/.env /home/*/.env; do
    [ -f "$candidate" ] && scan_one "$candidate"
done
exit 0
