#!/bin/sh
# Run pjdfstest against an hfsplus-fuse-mounted image.
#
# Usage:
#   tools/run-pjdfstest.sh [--image PATH] [--mountpoint PATH] [--config PATH]
#                          [--hnewfs PATH] [--fuse PATH] [--pjdfstest PATH]
#                          [--] [pjdfstest args...]
#
# Creates a fresh HFS+ image and mountpoint, runs pjdfstest on the mounted
# filesystem, then removes only the temporary artifacts created by this script.
# The exit status is pjdfstest's status, or non-zero when setup fails.

IMAGE=
MOUNTPOINT=
CONFIG=
HNEWFS=
FUSE_BIN=
PJDFSTEST=
TMP_WORKDIR=
OWN_IMAGE=0
OWN_MOUNTPOINT=0
FUSE_PID=

usage() {
	echo "usage: $0 [--image PATH] [--mountpoint PATH] [--config PATH]" >&2
	echo "          [--hnewfs PATH] [--fuse PATH] [--pjdfstest PATH] [--] [pjdfstest args...]" >&2
	exit 2
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--image|--mountpoint|--config|--hnewfs|--fuse|--pjdfstest)
			[ "$#" -ge 2 ] || usage
			option=$1
			value=$2
			case "$option" in
				--image) IMAGE=$value ;;
				--mountpoint) MOUNTPOINT=$value ;;
				--config) CONFIG=$value ;;
				--hnewfs) HNEWFS=$value ;;
				--fuse) FUSE_BIN=$value ;;
				--pjdfstest) PJDFSTEST=$value ;;
			esac
			shift 2
			;;
		-h|--help) usage ;;
		--) shift; break ;;
		*) break ;;
	esac
done

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd) || exit 1
: "${HNEWFS:=$REPO_ROOT/target/debug/hnewfs}"
: "${FUSE_BIN:=$REPO_ROOT/target/debug/hfsplus-fuse}"
: "${PJDFSTEST:=pjdfstest}"
: "${CONFIG:=$REPO_ROOT/tests/pjdfstest.toml}"
: "${TMPDIR:=/tmp}"

is_mounted() {
	# Linux has no "mount -p"; /proc/mounts has the same column layout.
	if [ -r /proc/mounts ] && [ "$(uname -s)" = Linux ]; then
		cat /proc/mounts
	else
		mount -p
	fi 2>/dev/null | awk -v target="$MOUNTPOINT" '$2 == target { found = 1 } END { exit !found }'
}

cleanup() {
	status=$?
	trap - 0 HUP INT TERM

	if [ -n "$MOUNTPOINT" ] && is_mounted; then
		if command -v fusermount3 >/dev/null 2>&1; then
			fusermount3 -u "$MOUNTPOINT" >/dev/null 2>&1 || true
		elif command -v fusermount >/dev/null 2>&1; then
			fusermount -u "$MOUNTPOINT" >/dev/null 2>&1 || true
		fi
		umount "$MOUNTPOINT" >/dev/null 2>&1 || true
		if is_mounted; then
			umount -f "$MOUNTPOINT" >/dev/null 2>&1 || true
		fi
	fi

	if [ -n "$FUSE_PID" ]; then
		kill "$FUSE_PID" >/dev/null 2>&1 || true
		wait "$FUSE_PID" >/dev/null 2>&1 || true
	fi

	if [ "$OWN_IMAGE" -eq 1 ]; then
		rm -f "$IMAGE"
	fi
	if [ "$OWN_MOUNTPOINT" -eq 1 ]; then
		rmdir "$MOUNTPOINT" >/dev/null 2>&1 || true
	fi
	if [ -n "$TMP_WORKDIR" ]; then
		rmdir "$TMP_WORKDIR" >/dev/null 2>&1 || true
	fi
	exit "$status"
}

trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -z "$IMAGE" ] || [ -z "$MOUNTPOINT" ]; then
	TMP_WORKDIR=$(mktemp -d "$TMPDIR/hfsplus-pjdfstest.XXXXXX") || {
		echo "cannot create temporary workspace under: $TMPDIR" >&2
		exit 1
	}
fi
if [ -z "$IMAGE" ]; then
	IMAGE="$TMP_WORKDIR/image"
	OWN_IMAGE=1
fi
if [ -z "$MOUNTPOINT" ]; then
	MOUNTPOINT="$TMP_WORKDIR/mnt"
	OWN_MOUNTPOINT=1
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
if [ ! -f "$CONFIG" ]; then
	echo "pjdfstest config not found: $CONFIG" >&2
	exit 1
fi
if [ -e "$IMAGE" ]; then
	echo "image already exists; refusing to overwrite: $IMAGE" >&2
	exit 1
fi
if is_mounted; then
	echo "mountpoint is already in use: $MOUNTPOINT" >&2
	exit 1
fi

mkdir -p "$MOUNTPOINT" || {
	echo "cannot create mountpoint: $MOUNTPOINT" >&2
	exit 1
}

# Give pjdfstest room for file creation, chmod, chown, and link tests.
# Stay at 128M: above this, hnewfs under-allocates the bitmap at -b 4096.
truncate -s 128M "$IMAGE" || {
	echo "truncate failed: $IMAGE" >&2
	exit 1
}
"$HNEWFS" -v PJDTest -J -b 4096 "$IMAGE" >/dev/null || {
	echo "hnewfs failed: $IMAGE" >&2
	exit 1
}

# pjdfstest switches to unprivileged users, which needs allow_other.
"$FUSE_BIN" "$IMAGE" "$MOUNTPOINT" --allow-other &
FUSE_PID=$!

i=0
while [ "$i" -lt 100 ]; do
	if is_mounted; then
		break
	fi
	if ! kill -0 "$FUSE_PID" >/dev/null 2>&1; then
		echo "hfsplus-fuse exited before mounting" >&2
		wait "$FUSE_PID" || true
		FUSE_PID=
		exit 1
	fi
	sleep 1
	i=$((i + 1))
done

if ! is_mounted; then
	echo "mount did not become ready: $MOUNTPOINT" >&2
	exit 1
fi

# mktemp makes the parent 0700, which would lock out those users.
[ -n "$TMP_WORKDIR" ] && chmod 755 "$TMP_WORKDIR"
chmod 755 "$MOUNTPOINT"

(
	cd "$MOUNTPOINT" || {
		echo "cannot cd to mounted filesystem: $MOUNTPOINT" >&2
		exit 1
	}
	exec "$PJDFSTEST" -c "$CONFIG" -p "$MOUNTPOINT" "$@"
)
exit $?
