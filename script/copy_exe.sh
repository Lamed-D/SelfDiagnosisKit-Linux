#!/bin/bash
# Deduplicated /proc/<pid>/exe collector (copies each unique dev:inode once, including deleted binaries)
set -u
base="${PWD}/CollectFile/NonVolatile"
seen=" "
for exe in /proc/[0-9]*/exe; do
    key=$(stat -L -c '%d:%i' "$exe" 2>/dev/null) || continue
    case "$seen" in
        *" $key "*) continue ;;
    esac
    seen="$seen$key "
    cp --parents --preserve=timestamps "$exe" "$base" 2>/dev/null || true
done
exit 0
