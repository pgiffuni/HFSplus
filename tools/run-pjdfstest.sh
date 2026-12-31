#!/bin/sh
# Run pjdfstest against an hfsplus-fuse-mounted image.
#
# Usage:
#   tools/run-pjdfstest.sh [--image PATH] [--mountpoint PATH] [--config PATH]
#                          [--hnewfs PATH] [--fuse PATH] [--pjdfstest PATH]
#                          [--] [pjdfstest args...]
#
# Creates a fresh HFS+ image, mounts it with hfsplus-fuse, runs pjdfstest
# inside the mountpoint, then unmounts and removes temporary artifacts.
# Exit status is pjdfstest's exit status (or non-zero on setup failure).

IMAGE=""
MOUNTPOINT=""
CONFIG=""
HNEWFS=""
FUSE_BIN=""
PJDFSTEST=""
TMP_WORKDIR=""

usage() {
	echo "usage: $0 [--image PATH] [--mountpoint PATH] [--config PATH]" >&2
	echo "          [--hnewfs PATH] [--fuse PATH] [--pjdfstest PATH] [--] [pjdfstest args...]" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
		--image) IMAGE="$2"; shift 2 ;;
		--mountpoint) MOUNTPOINT="$2"; shift 2 ;;
		--config) CONFIG="$2"; shift 2 ;;
		--hnewfs) HNEWFS="$2"; shift 2 ;;
		--fuse) FUSE_BIN="$2"; shift 2 ;;
		--pjdfstest) PJDFSTEST="$2"; shift 2 ;;
		-h|--help) usage ;;
		--) shift; break ;;
		*) break ;;
	esac
done

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

: "${HNEWFS:=$REPO_ROOT/target/debug/hnewfs}"
: "${FUSE_BIN:=$REPO_ROOT/target/debug/hfsplus-fuse}"
: "${PJDFSTEST:=pjdfstest}"
: "${CONFIG:=$REPO_ROOT/tests/pjdfstest.toml}"

cleanup() {
	status=$?
	# Unmount if mounted.
	if mount | grep -F "on $MOUNTPOINT " >/dev/null 2>&1; then
		if command -v fusermount >/dev/null 2>&1; then
			fusermount -u "$MOUNTPOINT" >/dev/null 2>&1 || true
		fi
		umount "$MOUNTPOINT" >/dev/null 2>&1 || true
	fi
	if [ -n "${FUSE_PID:-}" ]; then
		kill "$FUSE_PID" >/dev/null 2>&1 || true
		wait "$FUSE_PID" >/dev/null 2>&1 || true
	fi
	if mount | grep -F "on $MOUNTPOINT " >/dev/null 2>&1; then
		umount -f "$MOUNTPOINT" >/dev/null 2>&1 || true
	fi
	rmdir "$MOUNTPOINT" >/dev/null 2>&1 || true
	rm -f "$IMAGE"
	if [ -n "$TMP_WORKDIR" ]; then
		rmdir "$TMP_WORKDIR" >/dev/null 2>&1 || true
	fi
	exit "$status"
}
trap cleanup EXIT INT TERM

TMPDIR=${TMPDIR:-/tmp}
if [ -z "$IMAGE" ]; then
	TMP_WORKDIR=$(mktemp -d "$TMPDIR/hfsplus-pjdfstest.XXXXXX") || {
		echo "cannot create temporary workspace under: $TMPDIR" >&2
		exit 1
	}
	IMAGE="$TMP_WORKDIR/image"
fi
if [ -z "$MOUNTPOINT" ]; then
	MOUNTPOINT=$(mktemp -d "$TMPDIR/hfsplus-pjdfstest-mnt.XXXXXX") || {
		echo "cannot create temporary mountpoint under: $TMPDIR" >&2
		exit 1
	}
fi

if [ ! -x "$HNEWFS" ]; then
	echo "hnewfs not found or not executable: $HNEWFS" >&2
	exit 1
fi
if [ ! -x "$FUSE_BIN" ]; then
	echo "hfsplus-fuse not found or not executable: $FUSE_BIN" >&2
	exit 1
fi
if ! command -v "$PJDFSTEST" >/dev/null 2>&1; then
	echo "pjdfstest not found: $PJDFSTEST" >&2
	exit 1
fi

rm -f "$IMAGE"
if [ ! -d "$MOUNTPOINT" ]; then
	mkdir -p "$MOUNTPOINT" || {
		echo "cannot create mountpoint: $MOUNTPOINT" >&2
		exit 1
	}
fi

# 256 MiB gives pjdfstest room for file creation/chmod/chown/link tests.
truncate -s 256M "$IMAGE" || {
	echo "truncate failed: $IMAGE" >&2
	exit 1
}
"$HNEWFS" -v PJDTest -J -b 4096 "$IMAGE" >/dev/null || {
	echo "hnewfs failed: $IMAGE" >&2
	exit 1
}

"$FUSE_BIN" "$IMAGE" "$MOUNTPOINT" &
FUSE_PID=$!

# Wait for the mount to become visible.
i=0
mounted=0
while [ "$i" -lt 100 ]; do
	if mount | grep -F "on $MOUNTPOINT " >/dev/null 2>&1; then
		mounted=1
		break
	fi
	if ! kill -0 "$FUSE_PID" >/dev/null 2>&1; then
		echo "hfsplus-fuse exited before mounting" >&2
		wait "$FUSE_PID" || true
		exit 1
	fi
	sleep 1
	i=$((i + 1))
done

if [ "$mounted" -eq 0 ]; then
	echo "mount did not become ready: $MOUNTPOINT" >&2
	exit 1
fi

# Re-ensure mountpoint exists (cleanup trap may have removed it on early
# failure; the directory lives in /tmp so recreating is harmless).
mkdir -p "$MOUNTPOINT" 2>/dev/null || true

(
	if [ ! -d "$MOUNTPOINT" ]; then
		mkdir -p "$MOUNTPOINT" 2>/dev/null || {
			echo "cannot create mountpoint: $MOUNTPOINT" >&2
			exit 1
		}
	fi
	cd "$MOUNTPOINT" || {
		echo "cannot cd to mountpoint: $MOUNTPOINT" >&2
		exit 1
	}
	"$PJDFSTEST" -c "$CONFIG" -p "$MOUNTPOINT" "$@"
)
RESULT=$?

exit "$RESULT"
