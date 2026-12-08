#!/usr/bin/env bash
# Overhead of component_mcp_guard on non-MCP traffic (RFC 0001 §10: first "guard overhead under
# 1% p99 on non-MCP traffic"; since 2026-11-06 accepted at about 2.3% of the instructions per
# point-select transaction and about 1% TPS on read/write).
#
# sysbench runs as an ordinary account (no MCP_USER) against pairs of servers from the official
# MySQL image with the same data: in each pair one server never has the guard and the other has
# it installed before the data is loaded. Runs alternate between the two (the other one paused)
# in ABBA order. Every pair is fresh, because a server instance's speed varies from start to
# start by more than the 1% budget, so the result is the median over pairs of each pair's
# overhead. (Installing and uninstalling the guard on one server is not used either: after an
# uninstall the server does not return to its pre-install cost.)
#
# Usage: scripts/bench-mcp-guard.sh <mysql-image> <artifact-dir> [pairs] [rounds] [seconds] [threads]
#   e.g. scripts/bench-mcp-guard.sh mysql:26.10.0 dist/mcp-26.10.0 5 2 30 8
#   WORKLOADS="oltp_point_select" limits the sysbench workloads (default: point select, read/write).
#   INSTR_BUDGET=<percent> (default 3): the largest median instructions-per-transaction overhead
#   that passes.
#   WARMUP=<seconds> (default 10): the discarded warm-up before each measured run.
# The artifact dir holds component_mcp_guard.so for that release. Requires Docker. The servers get
# CPUs 0-7 (one loaded at a time) and sysbench CPUs 8-15 when the host has 16 or more.
#
# Per run: TPS, average latency, p99 latency, server CPU per transaction (the change in the
# server cgroup's CPU time over the run, divided by its transactions; it does not depend on
# which side limits throughput) and, when `sudo -n perf` works, the instructions mysqld
# retires per transaction (perf stat on the server process; nearly independent of cache,
# clock and neighbour load, so it shows small per-statement costs that timing hides on a
# shared host). p99 comes from sysbench's latency histogram: its printed
# percentile has two decimals, too coarse for sub-millisecond latencies, and histogram buckets
# are about 1.8% apart, so one run's p99 moves in steps of that size.
#
# Exit status: the gate is the median instructions-per-transaction overhead, the one metric
# stable enough on a shared host (TPS, latency and CPU time vary from run to run by more than
# the effect; they are reported, not gated). 0: at most INSTR_BUDGET on every workload;
# 1: above it on a workload; 2: the benchmark could not run (bad arguments, setup or a failed
# run); 3: no instruction counts (`sudo -n perf` does not work), so nothing was gated.
# RFC 0001 §10 accepted about 2.3% of the instructions per point-select transaction (and about
# 1% in TPS on read/write, which this gate does not check).
set -u
if [ $# -lt 2 ]; then
	echo "usage: $0 <mysql-image> <artifact-dir> [pairs] [rounds] [seconds] [threads]" >&2
	exit 2
fi
IMAGE=$1; ART=$2
PAIRS=${3:-5}; ROUNDS=${4:-2}; SECS=${5:-30}; THREADS=${6:-8}
WORKLOADS=${WORKLOADS:-"oltp_point_select oltp_read_write"}
for n in "$PAIRS" "$ROUNDS" "$SECS" "$THREADS"; do
	case $n in '' | *[!0-9]* | 0*) echo "pairs, rounds, seconds and threads must be positive integers" >&2; exit 2 ;; esac
done
INSTR_BUDGET=${INSTR_BUDGET:-3}
WARMUP=${WARMUP:-10}
case $WARMUP in '' | *[!0-9]* | 0*) echo "WARMUP must be a positive number of seconds" >&2; exit 2 ;; esac
awk -v b="$INSTR_BUDGET" 'BEGIN { exit !(b ~ /^[0-9]+([.][0-9]+)?$/ && b > 0) }' ||
	{ echo "INSTR_BUDGET must be a positive percentage, such as 3 or 2.5" >&2; exit 2; }
P=mcp-guard-bench-$$
SB_IMAGE=mcp-guard-bench-sysbench
cleanup() { for m in off on; do docker rm -f -v "$P-$m" >/dev/null 2>&1; docker volume rm -f "$P-$m-sock" >/dev/null 2>&1; done; }
trap 'cleanup; rm -f "${RES:-}"' EXIT
if [ "$(nproc)" -ge 16 ]; then SRV_CPUS=(--cpuset-cpus=0-7); SB_CPUS=(--cpuset-cpus=8-15); else SRV_CPUS=(); SB_CPUS=(); fi
printf 'FROM debian:12-slim\nRUN apt-get update -qq && apt-get install -y -qq sysbench >/dev/null && rm -rf /var/lib/apt/lists/*\n' |
	docker build -q -t "$SB_IMAGE" - >/dev/null 2>&1 || { echo "cannot build the sysbench image" >&2; exit 2; }

# sql MODE STATEMENTS: prints the result (without the password warning); returns mysql's status.
sql() {
	local out rc
	out=$(docker exec -i "$P-$1" mysql -uroot -pp -N -e "$2" 2>&1); rc=$?
	[ -z "$out" ] || printf '%s\n' "$out" | grep -v "Using a password"
	return "$rc"
}
# sb MODE ARGS...: sysbench against the server of MODE (off|on) through its Unix socket.
sb() { local m=$1; shift; docker run --rm "${SB_CPUS[@]}" -v "$P-$m-sock:/var/run/mysqld" "$SB_IMAGE" sysbench \
	--db-driver=mysql --mysql-socket=/var/run/mysqld/mysqld.sock --mysql-user=sbtest --mysql-password=sbpass \
	--mysql-db=sbtest --tables=8 --table-size=100000 "$@"; }
# Only the server under test runs: the other is paused, so it takes no CPU.
active() { docker unpause "$P-$1" >/dev/null 2>&1; docker pause "$P-$([ "$1" = on ] && echo off || echo on)" >/dev/null 2>&1; }
# perf runs as "sudo timeout --signal=INT N perf stat", so it always ends even when it cannot be
# stopped; a run whose early stop fails is rejected (its count would run past the workload). The
# probe checks the whole mechanism: start, early stop with pkill within 5 s, a numeric count.
perf_probe() {
	# The same mode as the runs: attach to a process (-p), so SIGINT ends perf at once.
	local out target job start ok=1
	out=$(mktemp)
	sh -c 'i=0; while [ "$i" -lt 100000000 ]; do i=$((i + 1)); done' &  # busy, so it retires instructions
	target=$!
	sudo -n timeout --signal=INT 20 perf stat -x, -e instructions -p "$target" 2>"$out" &
	job=$!
	start=$(date +%s)
	sleep 1
	if sudo -n pkill -INT -f "(^|/)perf stat -x, -e instructions -p $target\$" 2>/dev/null; then
		wait "$job" 2>/dev/null
		[ $(($(date +%s) - start)) -le 5 ] &&
			awk -F, '$3 ~ /^instructions/ && $1 ~ /^[0-9]+$/ && $1 > 0 { f = 1 } END { exit !f }' "$out" && ok=0
	else
		wait "$job" 2>/dev/null
	fi
	kill "$target" 2>/dev/null; wait "$target" 2>/dev/null
	rm -f "$out"
	return "$ok"
}
if perf_probe; then PERF=1; else
	PERF=0
	echo "== sudo -n perf does not work: no instruction counts, so the result is not gated (exit 3)" >&2
fi
server_cpu_usec() { docker exec "$P-$1" awk '/^usage_usec/ { print $2 }' /sys/fs/cgroup/cpu.stat; }

# start_pair: two fresh servers with the same data, the guard installed on "on".
start_pair() {
	cleanup
	for m in off on; do
		docker volume create "$P-$m-sock" >/dev/null
		docker run -d --name "$P-$m" "${SRV_CPUS[@]}" -v "$P-$m-sock:/var/run/mysqld" -e MYSQL_ROOT_PASSWORD=p \
			"$IMAGE" --innodb-buffer-pool-size=2G --max-connections=500 >/dev/null || return 1
	done
	for m in off on; do
		for _ in $(seq 1 90); do sql "$m" 'select 1' 2>/dev/null | grep -q '^1$' && break; sleep 2; done
		docker exec -u 0 "$P-$m" chmod 755 /var/run/mysqld
		# sbtest has no MCP_USER: its traffic is what the guard must not slow down.
		sql "$m" "CREATE DATABASE sbtest; CREATE USER sbtest@localhost IDENTIFIED BY 'sbpass'; GRANT ALL ON sbtest.* TO sbtest@localhost"
	done
	local pd; pd=$(sql on 'select @@plugin_dir')
	docker cp "$ART/component_mcp_guard.so" "$P-on:$pd/" >/dev/null && docker exec -u 0 "$P-on" chmod 0644 "$pd/component_mcp_guard.so"
	sql on "INSTALL COMPONENT 'file://component_mcp_guard'"
	[ "$(sql on "SELECT COUNT(*) FROM mysql.component WHERE component_urn = 'file://component_mcp_guard'")" = 1 ] || return 1
	[ "$(sql off "SELECT COUNT(*) FROM mysql.component")" = 0 ] || return 1
	for m in off on; do sb "$m" oltp_read_write prepare >/dev/null && settle "$m" || return 1; done
}

# Every measured run starts from the same state. A workload that writes changes the data (and
# leaves dirty pages and undo to purge), so the next run would start from a different state:
# on 2026-12-05 read/write TPS moved by up to 8 times within a pair. Before each run of such a
# workload the tables are loaded again, and after every load the server settles: its dirty
# pages are flushed and purge has caught up, so neither competes with the run.
writes() { case $1 in oltp_point_select | oltp_read_only | select_random_*) return 1 ;; *) return 0 ;; esac; }
reload() { # MODE
	sb "$1" oltp_read_write cleanup >/dev/null 2>&1 &&
		sb "$1" oltp_read_write prepare >/dev/null 2>&1 && settle "$1"
}
# settle MODE: flush dirty pages and wait for purge (at most 120 s; a server that does not
# settle by then is measured anyway, with a warning). Setting innodb_max_dirty_pages_pct to 0 also
# lowers innodb_max_dirty_pages_pct_lwm to 0, so both are restored, the maximum first, and
# checked: fails (the run stops) if they cannot be read or restored.
settle() {
	local m=$1 saved pct lwm dirty hist settled=0
	saved=$(sql "$m" 'SELECT @@innodb_max_dirty_pages_pct, @@innodb_max_dirty_pages_pct_lwm') || saved=
	read -r pct lwm <<<"$saved"
	if ! [[ ${pct:-} =~ ^[0-9]+(\.[0-9]+)?$ && ${lwm:-} =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
		echo "cannot read the dirty-page settings of server $m: '$saved'" >&2
		return 1
	fi
	sql "$m" 'SET GLOBAL innodb_max_dirty_pages_pct = 0' >/dev/null || { echo "cannot start flushing on server $m" >&2; return 1; }
	for _ in $(seq 1 120); do
		dirty=$(sql "$m" "SELECT variable_value FROM performance_schema.global_status WHERE variable_name = 'Innodb_buffer_pool_pages_dirty'") || dirty=
		hist=$(sql "$m" "SELECT count FROM information_schema.innodb_metrics WHERE name = 'trx_rseg_history_len'") || hist=
		if [[ $dirty =~ ^[0-9]+$ && $hist =~ ^[0-9]+$ ]] && [ "$dirty" -le 64 ] && [ "$hist" -le 1000 ]; then settled=1; break; fi
		sleep 1
	done
	if ! sql "$m" "SET GLOBAL innodb_max_dirty_pages_pct = $pct; SET GLOBAL innodb_max_dirty_pages_pct_lwm = $lwm" >/dev/null ||
		[ "$(sql "$m" 'SELECT @@innodb_max_dirty_pages_pct, @@innodb_max_dirty_pages_pct_lwm' | tr '\t' ' ')" != "$pct $lwm" ]; then
		echo "cannot restore the dirty-page settings of server $m ($pct, $lwm)" >&2
		return 1
	fi
	[ "$settled" = 1 ] || echo "server $m did not settle in 120 s ($dirty dirty pages, history length $hist): measured anyway" >&2
	return 0
}

# run MODE WORKLOAD: for a workload that writes, fresh tables; then a discarded warm-up of WARMUP
# seconds (sysbench 1.0 has no --warmup-time), then prints
# "tps avg_ms p99_ms cpu_us_per_txn instructions_per_txn" (0 without perf) of one measured run. Fails if the run produced no result.
run() {
	local m=$1 w=$2 out cpu0 cpu1
	if writes "$w"; then reload "$m" || { echo "cannot reload the tables for $w on $m" >&2; return 1; }; fi
	sb "$m" --threads="$THREADS" --time="$WARMUP" "$w" run >/dev/null 2>&1
	local perf_out instr=0 perf_job=""
	perf_out=$(mktemp)
	cpu0=$(server_cpu_usec "$m")
	if [ "$PERF" = 1 ]; then
		# Counts from just before sysbench starts until it exits (then SIGINT, or the timeout): the window
		# covers the whole measured run; the extra is sysbench's start and connect, the same in
		# both modes, while mysqld is idle.
		sudo -n timeout --signal=INT $((SECS + 30)) perf stat -x, -e instructions \
			-p "$(docker inspect -f '{{.State.Pid}}' "$P-$m")" 2>"$perf_out" &
		perf_job=$!
		sleep 0.5
	fi
	out=$(sb "$m" --threads="$THREADS" --time="$SECS" --histogram=on --percentile=99 "$w" run 2>&1 | awk '
		/transactions:/ { gsub(/[(]/, "", $3); tps = $3 }
		/^ *avg:/ { avg = $2 }
		/^ *[0-9.]+ *\|/ { v[n] = $1; c[n] = $NF; total += $NF; n++ }
		END { want = 0.99 * total; for (i = 0; i < n; i++) { s += c[i]; if (s >= want) { p = v[i]; break } }
		      printf "%s %s %s\n", tps, avg, p }')
	cpu1=$(server_cpu_usec "$m")
	if [ "$PERF" = 1 ]; then
		# Stop it at the workload's end. If that fails, its timeout still ends it (no hang), but
		# the count then runs past the workload, so the run is rejected.
		local stopped=1
		sudo -n pkill -INT -f "(^|/)perf stat -x, -e instructions -p $(docker inspect -f '{{.State.Pid}}' "$P-$m")\$" 2>/dev/null && stopped=0
		wait "$perf_job" 2>/dev/null
		if [ "$stopped" != 0 ]; then
			echo "perf could not be stopped at the end of $w on $m: count rejected" >&2
			rm -f "$perf_out"
			return 1
		fi
		instr=$(awk -F, '$3 ~ /^instructions/ && $1 ~ /^[0-9]+$/ { print $1 }' "$perf_out")
		if ! [ "${instr:-0}" -gt 0 ] 2>/dev/null; then
			echo "perf gave no instruction count for $w on $m: $(head -c 300 "$perf_out")" >&2
			rm -f "$perf_out"
			return 1
		fi
	fi
	rm -f "$perf_out"
	awk -v o="$out" -v d=$((cpu1 - cpu0)) -v t="$SECS" -v i="${instr:-0}" 'BEGIN { split(o, f, " ");
		if (!(f[1] > 0 && f[2] > 0 && f[3] > 0 && d > 0)) exit 1
		printf "%s %s %s %.3f %.0f\n", f[1], f[2], f[3], d / (f[1] * t), i / (f[1] * t) }' || { echo "no result from $w on $m: '$out'" >&2; return 1; }
}
median() { sort -g | awk '{ a[NR] = $1 } END { if (NR == 0) exit 1; printf "%.17g", (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2 }'; }
# overhead PCT: the guard's overhead in % for a metric (column) of a workload in a pair; TPS
# counts a drop, the others an increase. At full precision (%.17g): only the display rounds, so the
# budget check sees the measured value.
overhead() { # pair workload column
	local off on
	off=$(awk -v p="$1" -v w="$2" -v c="$3" '$1 == p && $2 == w && $3 == "off" { print $c }' "$RES" | median)
	on=$(awk -v p="$1" -v w="$2" -v c="$3" '$1 == p && $2 == w && $3 == "on" { print $c }' "$RES" | median)
	if [ "$3" = 4 ]; then awk -v a="$off" -v b="$on" 'BEGIN { printf "%+.17g", (a - b) * 100 / b }'
	else awk -v a="$off" -v b="$on" 'BEGIN { printf "%+.17g", (b - a) * 100 / a }'; fi
}

RES=$(mktemp)
echo "== $IMAGE: $PAIRS fresh server pairs x $ROUNDS ABBA rounds, ${SECS}s runs, $THREADS threads, $(sb off --version 2>/dev/null | head -1 || true)"
for pair in $(seq 1 "$PAIRS"); do
	start_pair || { echo "cannot start server pair $pair" >&2; exit 2; }
	for w in $WORKLOADS; do
		for r in $(seq 1 "$ROUNDS"); do
			if [ $((r % 2)) = 1 ]; then order="off on"; else order="on off"; fi
			for m in $order; do
				active "$m"
				out=$(run "$m" "$w") || exit 2
				echo "$pair $w $m $out" | tee -a "$RES" |
					awk '{ printf "  pair %s  %-18s guard %-3s  tps %10.1f  avg %7.3f ms  p99 %7.3f ms  cpu %8.3f us/txn  instr %9d/txn\n", $1, $2, $3, $4, $5, $6, $7, $8 }'
			done
		done
	done
done
echo "== guard overhead per pair (median of its runs), then the median over pairs"
above=0
for w in $WORKLOADS; do
	cols="4 5 6 7"; [ "$PERF" = 1 ] && cols="$cols 8"
	for col in $cols; do
		name=$(case $col in 4) echo tps ;; 5) echo "avg latency" ;; 6) echo "p99 latency" ;; 7) echo "cpu/txn" ;; 8) echo "instr/txn" ;; esac)
		per=""; for pair in $(seq 1 "$PAIRS"); do per="$per $(overhead "$pair" "$w" "$col")"; done
		med=$(printf '%s\n' $per | median)
		printf '  %-18s %-12s pairs:%s  median %+.2f%%\n' "$w" "$name" "$(printf ' %+.2f%%' $per)" "$med"
		if [ "$col" = 8 ] && awk -v p="$med" -v b="$INSTR_BUDGET" 'BEGIN { exit !(p > b) }'; then
			above=1
			echo "  $w: instructions per transaction above the ${INSTR_BUDGET}% budget"
		fi
	done
done
echo "== TPS, latency and CPU time are reported only: on a shared host they vary by more than the effect"
if [ "$PERF" != 1 ]; then echo "== no instruction counts (sudo -n perf does not work): not gated"; exit 3; fi
if [ "$above" = 1 ]; then echo "== FAIL: median instructions-per-transaction overhead above ${INSTR_BUDGET}% on a workload"; exit 1; fi
echo "== PASS: median instructions-per-transaction overhead at most ${INSTR_BUDGET}% on every workload"
exit 0
