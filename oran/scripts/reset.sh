#!/usr/bin/env bash
set -euo pipefail

# Stop only the stack processes; do not use a pattern that can match this script.
pkill -f '[n]etopeer2-server' 2>/dev/null || true
pkill -f '[s]ysrepo-plugind' 2>/dev/null || true
pkill -f '[s]ysrepod' 2>/dev/null || true
for _ in $(seq 1 50); do
	if ! pgrep -f '[n]etopeer2-server' >/dev/null \
		&& ! pgrep -f '[s]ysrepo-plugind' >/dev/null \
		&& ! pgrep -f '[s]ysrepod' >/dev/null; then
		break
	fi
	sleep 0.2
done
if pgrep -f '[n]etopeer2-server' >/dev/null \
	|| pgrep -f '[s]ysrepo-plugind' >/dev/null \
	|| pgrep -f '[s]ysrepod' >/dev/null; then
	echo "reset failed: leftover netopeer2/sysrepo process" >&2
	pgrep -af 'netopeer2|sysrepo' >&2 || true
	exit 1
fi
for _ in $(seq 1 50); do
	if ! ss -ltn 2>/dev/null | grep -q ':6513 '; then
		break
	fi
	sleep 0.2
done
if ss -ltn 2>/dev/null | grep -q ':6513 '; then
	echo "reset failed: port 6513 is still in use" >&2
	ss -ltnp 2>/dev/null | grep ':6513 ' >&2 || true
	exit 1
fi
rm -f /dev/shm/sr_* /dev/shm/srsub_* 2>/dev/null || true
unset LD_PRELOAD LD_LIBRARY_PATH OPENSSL_CONF COMPOSITE_MLDSA_SK COMPOSITE_MLDSA_PK
