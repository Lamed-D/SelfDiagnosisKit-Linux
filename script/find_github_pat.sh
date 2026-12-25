#!/bin/bash
# Masked GitHub PAT (ghp_ 40 chars / github_pat_ 93 chars) plaintext trace scanner
# Never outputs raw tokens; emits PATH=<path>\tLINE=<line>\tTYPE=<type>\tVALUE=<masked>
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
            while (match(substr(line, pos), /(^|[^A-Za-z0-9_])(ghp_[A-Za-z0-9_]{36}|github_pat_[A-Za-z0-9_]{82})([^A-Za-z0-9_]|$)/)) {
                seg = substr(line, pos + RSTART - 1, RLENGTH)
                if (index(seg, "github_pat_") > 0) {
                    printf "PATH=%s\tLINE=%d\tTYPE=GITHUB_FGPAT\tVALUE=github_pat_********\n", src, FNR
                } else {
                    printf "PATH=%s\tLINE=%d\tTYPE=GITHUB_PAT\tVALUE=ghp_********\n", src, FNR
                }
                pos += RSTART + RLENGTH - 1
            }
        }
    ' "$f" 2>/dev/null
}

for candidate in /etc/environment /root/.git-credentials /home/*/.git-credentials /root/.netrc /home/*/.netrc /root/.config/gh/hosts.yml /home/*/.config/gh/hosts.yml; do
    [ -f "$candidate" ] && scan_one "$candidate"
done
exit 0
