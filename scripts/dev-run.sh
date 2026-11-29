#!/usr/bin/env bash
# Build a crate for the dongle and run it from RAM (/tmp/avio-dev). Nothing is written to flash,
# a reboot returns the dongle to the flashed rootfs.
#
#   scripts/dev-run.sh avio-bridge android      build, copy, stop the old one, run in the foreground
#   scripts/dev-run.sh -d avio-bridge android    same, but detached; log in /tmp/avio-dev/avio-bridge.log
#   AVIO_HOST=192.168.50.2 scripts/dev-run.sh avio-bridge android    over the Wi-Fi AP instead of NCM
#
# A daemon that the rootfs supervises (init respawns it) may come back next to your copy:
# stop the supervised one first if that matters.
set -euo pipefail

HOST=${AVIO_HOST:-10.10.10.1}
KEY=${AVIO_SSH_KEY:-$HOME/Projects/ReverseEngineering/Carlinkit/carlinkit_ssh}
TARGET=armv7-unknown-linux-musleabihf
DIR=/tmp/avio-dev

detach=0
if [ "${1:-}" = "-d" ]; then detach=1; shift; fi
[ $# -ge 1 ] || { sed -n '2,10p' "$0"; exit 2; }
crate=$1; shift

cd "$(dirname "$0")/.."
cargo build --release --target "$TARGET" -p "$crate"
bin=target/$TARGET/release/$crate
[ -x "$bin" ] || { echo "no binary $bin (is $crate a binary crate?)" >&2; exit 1; }

ssh_opts=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
[ -f "$KEY" ] && ssh_opts+=(-i "$KEY")
dongle() { ssh "${ssh_opts[@]}" "root@$HOST" "$@"; }

# copy next to the old one, then move it into place (a running binary cannot be overwritten)
dongle "mkdir -p $DIR; killall $crate 2>/dev/null; true"
dongle "cat > $DIR/$crate.new && chmod +x $DIR/$crate.new && mv $DIR/$crate.new $DIR/$crate" < "$bin"
want=$(sha256sum "$bin" | cut -d' ' -f1)
have=$(dongle "sha256sum $DIR/$crate" | cut -d' ' -f1)
[ "$want" = "$have" ] || { echo "hash mismatch after copy" >&2; exit 1; }
echo "deployed $crate ($(stat -c %s "$bin") bytes, sha256 ${want:0:12}) to root@$HOST:$DIR"

if [ "$detach" = 1 ]; then
    dongle "setsid $DIR/$crate $* > $DIR/$crate.log 2>&1 < /dev/null & echo started; true"
else
    exec ssh -t "${ssh_opts[@]}" "root@$HOST" "$DIR/$crate $*"
fi
