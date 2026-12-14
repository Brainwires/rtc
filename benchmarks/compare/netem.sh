#!/usr/bin/env bash
# Manage Linux tc-netem WAN impairment on loopback (lo) for benchmarks/compare/harness.py.
#
#   netem.sh check [--dev lo]
#   netem.sh apply [--delay 25ms] [--jitter 2ms] [--loss 1%] [--rate 2500kbit] [--limit 1000] [--dev lo]
#   netem.sh clear [--dev lo]
#   netem.sh run   [--delay 25ms] [--jitter 2ms] [--loss 1%] [--rate 2500kbit] [--limit 1000] [--dev lo] -- <cmd...>
#
# Exit status 0 on success, 3 when tc-netem is unavailable (non-Linux, missing tc, lacking
# CAP_NET_ADMIN / passwordless sudo, or missing sch_netem kernel module), 2 on bad usage.
set -euo pipefail

DEV="lo"
DELAY=""
JITTER=""
LOSS=""
RATE=""
LIMIT=""
TC_CMD=()

resolve_tc() {
	if [ "$(uname -s)" != "Linux" ]; then
		echo "tc netem requires Linux (host is $(uname -s))"
		return 3
	fi
	if ! command -v tc >/dev/null 2>&1; then
		echo "tc (iproute2) is not installed"
		return 3
	fi
	if [ "$(id -u)" -eq 0 ]; then
		TC_CMD=(tc)
		return 0
	fi
	if command -v sudo >/dev/null 2>&1 && sudo -n tc qdisc show dev "$DEV" >/dev/null 2>&1; then
		TC_CMD=(sudo -n tc)
		return 0
	fi
	echo "tc netem requires root/CAP_NET_ADMIN or passwordless sudo for tc"
	return 3
}

clear_qdisc() {
	if [ ${#TC_CMD[@]} -gt 0 ]; then
		"${TC_CMD[@]}" qdisc del dev "$DEV" root >/dev/null 2>&1 || true
	fi
}

parse_opts() {
	while [ $# -gt 0 ]; do
		case "$1" in
		--dev)
			DEV=${2:?--dev requires a value}
			shift 2
			;;
		--delay)
			DELAY=${2:?--delay requires a value}
			shift 2
			;;
		--jitter)
			JITTER=${2:?--jitter requires a value}
			shift 2
			;;
		--loss)
			LOSS=${2:?--loss requires a value}
			shift 2
			;;
		--rate)
			RATE=${2:?--rate requires a value}
			shift 2
			;;
		--limit)
			LIMIT=${2:?--limit requires a value}
			shift 2
			;;
		--)
			shift
			break
			;;
		*)
			echo "unknown option: $1" >&2
			exit 2
			;;
		esac
	done
	REMAINING=("$@")
}

build_netem_args() {
	NETEM_ARGS=()
	if [ -n "$LIMIT" ]; then
		NETEM_ARGS+=(limit "$LIMIT")
	fi
	if [ -n "$DELAY" ]; then
		NETEM_ARGS+=(delay "$DELAY")
		if [ -n "$JITTER" ]; then
			NETEM_ARGS+=("$JITTER")
		fi
	fi
	if [ -n "$LOSS" ]; then
		NETEM_ARGS+=(loss "$LOSS")
	fi
	if [ -n "$RATE" ]; then
		NETEM_ARGS+=(rate "$RATE")
	fi
	if [ ${#NETEM_ARGS[@]} -eq 0 ]; then
		echo "at least one of --delay, --loss, or --rate is required" >&2
		exit 2
	fi
}

cmd=${1:-}
shift || true
REMAINING=()
parse_opts "$@"

case "$cmd" in
check)
	reason=$(resolve_tc) || {
		rc=$?
		echo "$reason"
		exit "$rc"
	}
	resolve_tc >/dev/null
	# Probe netem support (catches missing CAP_NET_ADMIN or sch_netem module).
	if ! "${TC_CMD[@]}" qdisc replace dev "$DEV" root netem delay 1ms >/dev/null 2>&1; then
		echo "tc netem qdisc failed on $DEV (missing CAP_NET_ADMIN or sch_netem kernel module)"
		exit 3
	fi
	clear_qdisc
	exit 0
	;;
apply)
	reason=$(resolve_tc) || {
		rc=$?
		echo "$reason" >&2
		exit "$rc"
	}
	resolve_tc >/dev/null
	build_netem_args
	"${TC_CMD[@]}" qdisc replace dev "$DEV" root netem "${NETEM_ARGS[@]}"
	;;
clear)
	if resolve_tc >/dev/null 2>&1; then
		clear_qdisc
	fi
	;;
run)
	if [ ${#REMAINING[@]} -eq 0 ]; then
		echo "netem.sh run requires -- <command...>" >&2
		exit 2
	fi
	reason=$(resolve_tc) || {
		rc=$?
		printf '{"status":"na","reason":"%s"}\n' "$reason"
		exit "$rc"
	}
	resolve_tc >/dev/null
	build_netem_args
	trap clear_qdisc EXIT INT TERM
	if ! "${TC_CMD[@]}" qdisc replace dev "$DEV" root netem "${NETEM_ARGS[@]}" 2>/dev/null; then
		printf '{"status":"na","reason":"tc netem qdisc failed on %s (missing CAP_NET_ADMIN or sch_netem)"}\n' "$DEV"
		exit 3
	fi
	rc=0
	"${REMAINING[@]}" || rc=$?
	exit "$rc"
	;;
*)
	sed -n '2,9p' "$0" >&2
	exit 2
	;;
esac
