#!/bin/bash
set -eu
case "${1:-readonly}" in
install)
 . /etc/os-release
 [ "$ID" = ubuntu ] && [ "$(uname -m)" = aarch64 ] || exit 1
 echo 'Requires disposable Ubuntu VM snapshot; installs packages and starts Docker.'
 read -r -p 'Type INSTALL to consent: ' consent
 [ "$consent" = INSTALL ] || exit 1
 command -v curl; command -v gpg
 tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
 curl --fail --silent --show-error --proto '=https' https://download.docker.com/linux/ubuntu/gpg -o "$tmp/docker.asc"
 gpg --batch --show-keys --with-colons "$tmp/docker.asc" > "$tmp/key.txt"
 fingerprint=$(awk -F: '$1=="fpr" {print $10; exit}' "$tmp/key.txt")
 [ "$fingerprint" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ] || exit 1
 case "${VERSION_CODENAME:-}" in jammy|noble) ;; *) echo 'Unqualified Ubuntu release'; exit 1;; esac
 printf 'deb [arch=arm64 signed-by=/etc/apt/keyrings/docker-r32.asc] https://download.docker.com/linux/ubuntu %s stable\n' "$VERSION_CODENAME" > "$tmp/docker-r32.list"
 sudo install -d -m 0755 /etc/apt/keyrings
 sudo install -m 0644 "$tmp/docker.asc" /etc/apt/keyrings/docker-r32.asc
 sudo install -m 0644 "$tmp/docker-r32.list" /etc/apt/sources.list.d/docker-r32.list
 sudo apt-get update -o APT::Update::Error-Mode=any
 sudo apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
 ;;
readonly) command -v docker; docker version; docker info --format '{{json .SecurityOptions}}'; docker info --format '{{.CgroupVersion}}'; docker buildx version; docker compose version;;
*) echo 'Unsupported mode'; exit 1;;
esac
