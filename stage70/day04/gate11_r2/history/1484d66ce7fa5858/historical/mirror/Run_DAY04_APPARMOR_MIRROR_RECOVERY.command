#!/bin/bash
# Download-only helper for existing pinned Gate 11 admission candidate.
set -u -o pipefail
umask 077
export LC_ALL=C
if [[ $(/usr/bin/uname -s) != Darwin ]]; then echo 'MAC_ONLY'; exit 4; fi
EVENTS="$HOME/Documents/CyberSecurity_2.0/Events"
[[ -d "$EVENTS" && ! -L "$EVENTS" ]] || { echo 'EVENTS_DIRECTORY_REQUIRED'; exit 4; }
LOG=$(/usr/bin/mktemp -d "$EVENTS/DAY04_APPARMOR_MIRROR_XXXXXX") || exit 4
finish() {
  rc=$?
  trap - EXIT
  printf '%s\n' "$rc" > "$LOG/exitcode"
  printf 'Production: BLOCKED/NO-GO\n' > "$LOG/disposition.txt"
  (cd "$LOG" && /usr/bin/find . -type f ! -name SHA256SUMS.txt -print | /usr/bin/sort | while IFS= read -r p; do /usr/bin/shasum -a 256 "$p" || exit 1; done > SHA256SUMS.txt) || exit 4
  echo "MIRROR_EVIDENCE_DIRECTORY=$LOG"
  local tmp
  tmp=$(/usr/bin/mktemp -d "$EVENTS/.mirror_export_XXXXXX") || exit 4
  (cd "$EVENTS" && /usr/bin/zip -q -r "$tmp/event.zip" "${LOG##*/}") && /usr/bin/unzip -tq "$tmp/event.zip" && /bin/ln "$tmp/event.zip" "$LOG.zip" || { echo "EXPORT_FAILED: raw logs retained in $LOG"; exit 4; }
  /bin/rm "$tmp/event.zip"; /bin/rmdir "$tmp"
  /usr/bin/shasum -a 256 "$LOG.zip"
  echo "MIRROR_EVIDENCE=$LOG.zip"
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
LAUNCHER="$HOME/Downloads/Run_DAY04_GATE11_ADMISSION.command"
ZSTD=/opt/homebrew/bin/zstd
LPIN=42ed53e669fbb6c168663db62a0c0dfd7f291baa6d187728b063e14e813b20db
NAME='apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb'
PIN=83c979c1f4b0f96aa33a251031400ff32df5aaee010ba745a2c938b4a4232be6a50f36ca7a1a75e284a787f3b66880e6eda25c3e4d56d74956f1d7563318a6bf
[[ -f "$LAUNCHER" && -x "$ZSTD" ]] || { echo 'LAUNCHER_OR_ZSTD_MISSING'; exit 4; }
printf '%s  %s\n' "$LPIN" "$LAUNCHER" | /usr/bin/shasum -a 256 -c > "$LOG/launcher_pin.txt" || exit 4
ZPIN=$(/usr/bin/shasum -a 256 "$ZSTD" | /usr/bin/awk '{print $1}') || exit 4
printf '%s\n' "$ZPIN" > "$LOG/zstd_observed_sha256.txt"
DIR=$(/usr/bin/mktemp -d "$HOME/Downloads/DAY04_APPARMOR.XXXXXX") || exit 4
DEB=''
i=0
for base in 'https://ftp.fau.de/ubuntu-ports' 'https://mirror.linux.duke.edu/pub/ubuntu'; do
  i=$((i+1)); url="$base/pool/main/a/apparmor/$NAME"; p="$LOG/attempt_$i"
  printf '%s\n' "$url" > "$p.url"
  printf '\nDownload only from %s\nType LAB_GATE11_APPARMOR_DOWNLOAD_ONLY: ' "$base" >/dev/tty
  IFS= read -r consent </dev/tty || exit 4
  if [[ "$consent" != LAB_GATE11_APPARMOR_DOWNLOAD_ONLY ]]; then echo DENIED > "$p.consent"; exit 4; fi
  echo GIVEN > "$p.consent"
  candidate="$DIR/$i-$NAME"
  /usr/bin/curl --disable --fail --show-error --silent --noproxy '*' --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --max-filesize 367038 --output "$candidate" --write-out '%{http_code}\n' "$url" > "$p.http" 2> "$p.stderr"
  rc=$?; printf '%s\n' "$rc" > "$p.exitcode"
  if [[ $rc != 0 ]]; then cat "$p.stderr"; echo 'MIRROR_FAILED'; continue; fi
  if [[ $(cat "$p.http") != 200 || $(/usr/bin/stat -f%z "$candidate") != 367038 ]]; then echo SIZE_OR_HTTP_MISMATCH > "$p.result"; exit 4; fi
  if ! printf '%s  %s\n' "$PIN" "$candidate" | /usr/bin/shasum -a 512 -c > "$p.sha512" 2>&1; then echo HASH_MISMATCH > "$p.result"; exit 4; fi
  echo VERIFIED_BYTES > "$p.result"
  DEB="$candidate"; break
done
[[ -n "$DEB" ]] || { echo 'NO_VERIFIED_DEB'; exit 4; }
# The existing launcher independently rechecks its signed chain and asks for review consent.
echo "VERIFIED_DEB=$DEB"
/bin/bash "$LAUNCHER" --gate11-admission-review --gate11-apparmor-deb "$DEB" --gate11-zstd "$ZSTD" --gate11-zstd-sha256 "$ZPIN" </dev/tty
rc=$?
printf '%s\n' "$rc" > "$LOG/admission_launcher.exitcode"
exit "$rc"
