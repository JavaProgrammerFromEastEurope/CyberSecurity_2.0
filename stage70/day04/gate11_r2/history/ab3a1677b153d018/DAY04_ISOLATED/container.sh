#!/bin/sh
set -eu
umask 077
export HOME=/tmp/labhome XDG_CONFIG_HOME=/tmp/labhome XDG_CACHE_HOME=/tmp/labhome XDG_DATA_HOME=/tmp/labhome
mkdir -p "$HOME"
check() { if ! "$@"; then echo 'CONTAINER_GATE_FAILED' >&2; exit 4; fi; }
value() { awk -v key="$1" '$1==key { print $2 }' "$2"; }
check test "$(id -u)" = 101
check test "$(value Seccomp: /proc/self/status)" = 2
check test "$(value NoNewPrivs: /proc/self/status)" = 1
check test "$(value CapEff: /proc/self/status)" = 0000000000000000
check test "$(cat /sys/fs/cgroup/pids.max)" = 384
check test "$(awk -F: 'NR>2 {gsub(/[[:space:]]/,"",$1);print $1}' /proc/net/dev)" = lo
check test "$(value max /sys/fs/cgroup/pids.events)" = 0
check test "$(value oom /sys/fs/cgroup/memory.events)" = 0
check test "$(value oom_kill /sys/fs/cgroup/memory.events)" = 0
check test -r /sys/fs/cgroup/pids.peak
check test "$(sha256sum /lab/nuclei | cut -d' ' -f1)" = f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477
check test "$(sha256sum /lab/marker.yaml | cut -d' ' -f1)" = d1d5f615b6f75af4414fe5d20908f761f6da82962d23e922071226c77ba2619d
check test "$(sha256sum /lab/nginx.conf | cut -d' ' -f1)" = d6039a97f9f0f1c8a275cc66d9d039420a201c52b6ba75379b3884bfba180d32
check awk 'NR>1 && $2=="00000000" {bad=1} END{exit bad+0}' /proc/net/route
printf 'CONFINEMENT=lo;uid101;seccomp2;nnp1;cap0;pid384\n'
nginx -t -c /lab/nginx.conf -p /tmp >&2
nginx -c /lab/nginx.conf -p /tmp &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :' EXIT
trap 'exit 4' INT TERM HUP
ready=0
for n in 1 2 3 4 5 6 7 8 9 10; do
    kill -0 "$server" || exit 4
    if awk '$2=="0100007F:46A0" && $4=="0A" {f=1} END{exit !f}' /proc/net/tcp; then ready=1; break; fi
    sleep 1
done
check test "$ready" = 1
# Only the byte-pinned static marker, no external interface, no arbitrary input.
set +e
timeout -k 2s 45s env -i HOME="$HOME" XDG_CONFIG_HOME="$HOME" XDG_CACHE_HOME="$HOME" XDG_DATA_HOME="$HOME" PATH=/usr/bin:/bin LANG=C NO_COLOR=1 /lab/nuclei -u http://127.0.0.1:18080/ -t /lab/marker.yaml -jsonl -silent -no-color -duc -ni -no-stdin -no-httpx -disable-redirects -omit-raw -omit-template -rate-limit 1 -concurrency 1 -bulk-size 1 -timeout 5 -retries 0 </dev/null >/tmp/result.jsonl 2>/tmp/nuclei.stderr
rc=$?
set -e
printf 'NUCLEI_EXIT=%s\n' "$rc"
cat /tmp/nuclei.stderr >&2
printf 'BEGIN_JSONL\n'; cat /tmp/result.jsonl; printf '\nEND_JSONL\n'
kill "$server"; wait "$server" || :
trap - EXIT
printf 'BEGIN_ACCESS\n'; cat /tmp/access.log; printf '\nEND_ACCESS\n'
cat /tmp/nginx-error.log >&2
printf 'PID_MAX=%s\n' "$(cat /sys/fs/cgroup/pids.max)"
printf 'PID_PEAK=%s\n' "$(cat /sys/fs/cgroup/pids.peak)"
printf 'PID_DENIALS=%s\n' "$(value max /sys/fs/cgroup/pids.events)"
printf 'OOM=%s\n' "$(value oom /sys/fs/cgroup/memory.events)"
printf 'OOM_KILL=%s\n' "$(value oom_kill /sys/fs/cgroup/memory.events)"
printf 'INTERFACES=%s\n' "$(awk -F: 'NR>2 {gsub(/[[:space:]]/,"",$1);print $1}' /proc/net/dev)"
check test "$rc" = 0
