#!/bin/bash
set -eu
mode=${1:-readonly}
if [ "$mode" = install ]; then
 . /etc/os-release
 [ "$ID" = ubuntu ] && [ "$(uname -m)" = aarch64 ] || { echo 'Ubuntu ARM64 required'; exit 1; }
 echo 'Installation changes OS packages and starts Docker. Confirm snapshot and review official repository setup: https://docs.docker.com/engine/install/ubuntu/'
 read -r -p 'Type INSTALL to install from an already configured official Docker repository: ' consent
 [ "$consent" = INSTALL ] || exit 1
 apt-cache policy docker-ce | grep -q 'https://download.docker.com/linux/ubuntu' || { echo 'Official repository not configured'; exit 1; }
 sudo apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
elif [ "$mode" = readonly ]; then
 command -v docker >/dev/null || { echo 'Docker absent'; exit 2; }
 docker version
 docker info --format '{{json .SecurityOptions}}'
 docker info --format '{{.CgroupVersion}}'
 docker compose version
elif [ "$mode" = runtime ]; then
 read -r -p 'Type LAB to run a local synthetic container: ' consent
 [ "$consent" = LAB ] || exit 1
 image='docker.io/library/python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3'
 docker image inspect "$image" >/dev/null
 docker run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user=10001:10001 --pids-limit=64 --memory=256m --cpus=1 "$image" python -B -c 'import os; assert os.getuid()==10001; s=open("/proc/self/status").read(); print(s); assert "NoNewPrivs:\t1" in s and "Seccomp:\t2" in s'
else exit 1; fi
