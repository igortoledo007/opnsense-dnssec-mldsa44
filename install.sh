#!/bin/sh
# Unbound 1.26.3 with ML-DSA-44 DNSSEC validation, for OPNsense: replaces /usr/local/sbin/unbound.
# Run from the unpacked release:  sh install.sh            (install)
#                                 sh install.sh --remove   (put the original back)
# The configuration is not changed. The original binary is kept as /usr/local/sbin/unbound.orig.

set -eu

PKGVER=1.26.3
SUM=840fd67fe3b71d60db82ee4262b5e3f8c7e1e4b689f56e0081e4c8d039a54a43
BIN=/usr/local/sbin/unbound
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "install.sh: $*" >&2; exit 1; }
running() { pgrep -x unbound >/dev/null 2>&1; }
restart() { pluginctl -s unbound restart >/dev/null 2>&1 || true; }
sum() { sha256 -q "$1"; }

[ "$(id -u)" = 0 ] || die "run this as root"
[ -x /usr/local/sbin/opnsense-version ] || die "this is not an OPNsense system"
[ "$(uname -m)" = amd64 ] || die "this build is for amd64 only"
[ -x "$BIN" ] || die "$BIN not found"

if [ "${1:-}" = "--remove" ]; then
	if [ "$(sum "$BIN")" != "$SUM" ]; then
		rm -f "$BIN.orig"
		echo "the installed unbound is not the patched one (a firmware update replaced it): nothing to put back"
		exit 0
	fi
	[ -f "$BIN.orig" ] || die "no $BIN.orig: run 'pkg install -f unbound' to bring the packaged binary back"
	was=; running && was=1
	install -S -m 755 -o root -g wheel "$BIN.orig" "$BIN" && rm -f "$BIN.orig"
	[ -z "$was" ] || restart
	echo "original unbound restored: $("$BIN" -V | head -1)"
	exit 0
fi

have=$(pkg query %v unbound 2>/dev/null || true)
[ "$have" = "$PKGVER" ] || die "this binary is built for the package unbound-$PKGVER; this system has unbound-${have:-none}. Nothing changed."
[ -f "$HERE/unbound" ] || die "unbound binary not found beside this script"
[ "$(sum "$HERE/unbound")" = "$SUM" ] || die "checksum mismatch, nothing changed"
if [ "$(sum "$BIN")" = "$SUM" ]; then echo "unbound $PKGVER with ML-DSA-44 is already installed"; exit 0; fi
chmod 755 "$HERE/unbound"
"$HERE/unbound" -V 2>/dev/null | grep -q "^Version $PKGVER" || die "the new binary does not run on this system. Nothing changed."

[ -f "$BIN.orig" ] || cp -p "$BIN" "$BIN.orig"
was=; running && was=1
install -S -m 755 -o root -g wheel "$HERE/unbound" "$BIN"
if [ -n "$was" ]; then
	restart
	sleep 4
	if ! running; then
		install -S -m 755 -o root -g wheel "$BIN.orig" "$BIN"; restart
		die "unbound did not start with the new binary: original put back"
	fi
fi
echo "unbound $PKGVER with ML-DSA-44 validation installed (original kept as $BIN.orig)"
echo "check: drill -D valid.mldsa44.dnstest.dev @127.0.0.1   (the flags must include ad)"
echo "a firmware update that touches unbound puts the packaged binary back"
