#!/bin/bash
# Collect shared libraries mapped into sshd and su processes for PAM/LD_PRELOAD backdoor inspection
set -u
base="${PWD}/CollectFile/NonVolatile"
for proc_name in sshd su; do
    for pid in $(pgrep -x "$proc_name" 2>/dev/null); do
        for mf in /proc/"$pid"/map_files/*; do
            lib=$(readlink "$mf" 2>/dev/null) || continue
            [ -f "$lib" ] && cp -n --preserve=timestamps --parents -- "$lib" "$base" 2>/dev/null || true
        done
    done
done
exit 0
