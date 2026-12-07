# Guard overhead rerun, 2026-12-07

A rerun of the guard overhead benchmark from [2026-12-05](../2026-12-05/README.md) with the improved method of `scripts/bench-mcp-guard.sh` (main at `510db74071f923a8a1a72dee16585a73281e4081`): every run of a workload that writes starts from freshly loaded tables and a settled server ([#14](https://github.com/askdba/mysql-mcp-components/pull/14)), and the result is gated on instructions per transaction ([#13](https://github.com/askdba/mysql-mcp-components/pull/13)). **These figures supersede the 2026-12-05 overhead figures.** The smoke results of 2026-12-05 are unchanged.

## Environment and artifacts

The same host and artifacts as on 2026-12-05:

- **Host:** an Oracle Cloud VM, `VM.Standard.A1.Flex` with 16 OCPU (Ampere Neoverse-N1, **arm64**) and 96 GB; Linux 7.0.0-1012-oracle, Docker 29.1.3, perf 7.0.14. Not a dedicated host. **amd64 is not measured.**
- **Guard:** `component_mcp_guard.so` 1.0.0-rc.2 from `ghcr.io/askdba/mysql-mcp@sha256:f5f94a751149dc4fd1f56b7e41a99b0c32185ab1762548ab0f405ef402abdf01`, `sha256:d302bd470b970de6e6389ad943418b0af45720d04d9255b3477cdd4ab6b413d7`.
- **Server:** `mysql@sha256:7b16ec7caa94ca7e92f4c5ec287de69d2e8738db056ceb629022951a6f6d910b` (MySQL 26.10.0).

## Method

`scripts/bench-mcp-guard.sh <mysql image> guard 5 2 30 8`:
- sysbench 1.0.20, 8 threads, 30-second runs, each after a discarded 10-second warm-up;
- 5 fresh pairs of servers, with the guard installed on one server of each pair; runs alternate in ABBA order with the other server paused;
- `oltp_read_write` runs each start from tables loaded again, after the server has flushed its dirty pages and purge has caught up;
- the result is the median over pairs of each pair's median.

Raw log: [bench-mcp-guard-26.10.0-arm64.log](bench-mcp-guard-26.10.0-arm64.log). The script exited 0 (instructions per transaction within its 3% budget on both workloads).

## Results

**Instructions per transaction** is the figure to quote: it is nearly independent of cache, clock and neighbour load.

| Workload | Instructions per transaction | CPU time per transaction | TPS | p99 latency |
|---|---|---|---|---|
| `oltp_point_select` | **+2.21%** (pairs +1.87% to +2.31%) | +4.93% (−0.27% to +8.37%) | +2.00% (−0.80% to +5.93%) | +4.30% (−27.16% to +18.75%) |
| `oltp_read_write` | **+0.96%** (pairs +0.62% to +1.51%) | +2.43% (+1.05% to +3.84%) | −0.69% (−1.90% to +0.84%) | −0.10% (−3.16% to +8.30%) |

How to read this:
- **Against RFC 0001 §10:** it accepted about 2.3% in instructions per point-select transaction, and the point-select result (+2.21%) agrees. For read/write it accepted about 1% in **TPS**, not instructions: the read/write TPS result here is −0.69% (pairs −1.90% to +0.84%), within that bound. The read/write instruction figure (+0.96%) has no RFC counterpart and is reported for information.
- **Read/write varies much less than on 2026-12-05:** TPS ranged from 500.9 to 626.6 over all 20 runs (85.9 to 680.3 before), and its TPS overhead across pairs is within ±2%. Throughput still moves within a pair: pair 5 rose from 500.9 to 591.0 TPS over its runs, in both modes.
- **Point select still varies with the host:** in pair 5, throughput fell from about 79,000 to about 62,000 TPS in both modes, so its TPS, CPU time and p99 are reported for completeness only. On a point select of about 0.09 ms, sysbench's latency resolution is coarse as well.
- Most of the remaining cost is MySQL's own event dispatch to a subscribed component, which a component cannot reduce (RFC 0001 §10).

## Reproduce

```sh
# askdba/mysql-mcp-components at 510db74071f923a8a1a72dee16585a73281e4081 or later
IMG=ghcr.io/askdba/mysql-mcp@sha256:f5f94a751149dc4fd1f56b7e41a99b0c32185ab1762548ab0f405ef402abdf01
cid=$(docker create "$IMG")
mkdir -p guard && docker cp "$cid:/usr/lib64/mysql/plugin/component_mcp_guard.so" guard/ && docker rm "$cid"
scripts/bench-mcp-guard.sh mysql@sha256:7b16ec7caa94ca7e92f4c5ec287de69d2e8738db056ceb629022951a6f6d910b guard 5 2 30 8
```

Instructions per transaction need `sudo -n perf`; without it the script exits 3 and reports no instruction figures.
