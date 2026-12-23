#!/bin/bash
set -euo pipefail
case "${1:-doctor}" in
 doctor|status) ;;
 *) printf '%s\n' 'Deployment disabled: Production BLOCKED/NO-GO' >&2; exit 2;;
esac
[ "$(uname -s)" = Linux ] || { echo 'Run inside Ubuntu guest'; exit 2; }
[ "$(uname -m)" = aarch64 ] || { echo 'ARM64 qualification required'; exit 2; }
[ -z "${DOCKER_HOST:-}" ] && [ -z "${DOCKER_CONTEXT:-}" ] || { echo 'Docker environment overrides denied'; exit 2; }
command -v docker >/dev/null
[ -S /var/run/docker.sock ] || exit 2
printf '%s\n' 'Read-only preflight; Production BLOCKED/NO-GO'
cat /etc/os-release
uname -m
free -h
df -h .
docker --host unix:///var/run/docker.sock version
docker --host unix:///var/run/docker.sock info --format '{{json .SecurityOptions}}'
docker --host unix:///var/run/docker.sock info --format '{{.CgroupVersion}}'
docker compose version
docker buildx version
stat -c '%a %U %G %n' /var/run/docker.sock
printf '%s\n' 'Preflight completed; deployment not authorized'
