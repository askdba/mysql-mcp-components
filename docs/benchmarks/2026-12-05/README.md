# Release validation, 2026-12-05

Smoke tests and the guard overhead benchmark for **mysql-mcp-components v1.0.0-rc.2** and **mysql-mcp-server v1.9.0-rc.3**, run on the published artifacts.

## Environment

- **Host:** an Oracle Cloud VM, `VM.Standard.A1.Flex` with 16 OCPU (Ampere Neoverse-N1, **arm64**) and 96 GB, in us-ashburn-1.
- **Software:** Linux 7.0.0-1012-oracle, Docker 29.1.3.
- **amd64:** not measured here. These numbers are for arm64 only.

| Artifact | Version | Digest |
|---|---|---|
| `ghcr.io/askdba/mysql-mcp:8.4` | 1.0.0-rc.2 (MySQL 8.4.13) | `sha256:31bce58e561988c46f4a84065926279e33d693107673409c4aabed23b4da34db` |
| `ghcr.io/askdba/mysql-mcp:9.7` | 1.0.0-rc.2 (MySQL 9.7.4) | `sha256:09788c47392629ca4083e17b6df4f367de9f57a5812c2e50efa01574e59fc923` |
| `ghcr.io/askdba/mysql-mcp:26.10` | 1.0.0-rc.2 (MySQL 26.10.0) | `sha256:f5f94a751149dc4fd1f56b7e41a99b0c32185ab1762548ab0f405ef402abdf01` |
| `component_mcp_guard.so` (from the 26.10 image) | 1.0.0-rc.2 | `sha256:d302bd470b970de6e6389ad943418b0af45720d04d9255b3477cdd4ab6b413d7` |
| `mysql:26.10.0` (benchmark base) | 26.10.0 | `sha256:7b16ec7caa94ca7e92f4c5ec287de69d2e8738db056ceb629022951a6f6d910b` |
| `mysql-mcp-server` | 1.9.0-rc.3, linux arm64 release binary | archive `mysql-mcp-server_1.9.0-rc.3_linux_arm64.tar.gz`: `sha256:bfa568859562a59b4e1e50cbb07a3ba7cd5d2978368cf3a4123e4f5f31b41059` (as in the release's `checksums.txt`); binary: `sha256:45cfc8726b3681cbbce8590ae9c72e15ff17831badde0f6a4f4b1b322cd40ed2` |

## Smoke tests

Summary: [smoke.txt](smoke.txt). The full output of every check, including the failed first run on 8.4, is in [raw/](raw/).

**mysql-mcp-server v1.9.0-rc.3** with `scripts/smoke-mcp-http.sh` (in askdba/mysql-mcp-server). It covers the stdio, HTTP, REST and TLS modes and the start-up refusals. **50 passed, 0 failed on every target:**

| Target | Server version |
|---|---|
| MySQL 8.0 | 8.0.46 |
| MySQL 8.4 | 8.4.13 |
| MySQL 9.7 | 9.7.4 |
| MySQL 26.10 | 26.10.0 |
| MariaDB 11.4 | 11.4.13 |
| MariaDB 12.3 | 12.3.3 |
| `mysql-mcp:26.10` (guard, tool pack and endpoint image) | 26.10.0 |

**mysql-mcp images** with `scripts/test-mysql-mcp-image.sh`, on the published images:

| Image | Result |
|---|---|
| `mysql-mcp:8.4` | 36 passed, 0 failed on two reruns. The first run ([raw/img-8.4.log](raw/img-8.4.log)) had 2 failures: "plain container -- did not start", and a check that reuses that container's volume. Its container logs were not kept, so the cause was not determined. |
| `mysql-mcp:9.7` | 36 passed, 0 failed |
| `mysql-mcp:26.10` | 51 passed, 0 failed, including the `component_mcp` endpoint over HTTPS |

## Guard overhead on non-MCP traffic

> **Superseded:** the overhead figures below were rerun on 2026-12-07 with an improved method (fresh tables and a settled server before every writing run). See [2026-12-07](../2026-12-07/README.md): +2.21% instructions per point-select transaction, and −0.69% TPS (+0.96% instructions per transaction) on read/write.

**What it measures:** the cost of having `component_mcp_guard` installed for ordinary sessions, meaning accounts without `MCP_USER` (RFC 0001 §10). It does not measure the cost of MCP tool calls.

**Method** (`scripts/bench-mcp-guard.sh mysql:26.10.0 <dir> 5 2 30 8`):
- sysbench 1.0.20, 8 threads, 30-second runs;
- 5 fresh pairs of servers from the official image, with the guard installed on one server of each pair;
- runs alternate within a pair in ABBA order, with the other server paused;
- the result is the median over pairs of each pair's median.

Raw log: [bench-mcp-guard-26.10.0-arm64.log](bench-mcp-guard-26.10.0-arm64.log).

| Workload | Instructions per transaction | CPU time per transaction | TPS | p99 latency |
|---|---|---|---|---|
| `oltp_point_select` | **+2.17%** (pairs +1.95% to +2.23%) | +4.61% (+2.05% to +8.81%) | +4.90% (−3.37% to +6.39%) | −0.68% (−12.00% to +6.43%) |
| `oltp_read_write` | **+1.30%** (pairs −5.17% to +4.83%) | +2.65% (−4.75% to +4.23%) | not usable (see below) | not usable |

How to read this:
- **Instructions per transaction** is the stable figure here. Its spread across pairs is small on point select, and RFC 0001 §10 accepted about 2.3% of it per point-select transaction (askdba/myvector#277), which the point-select result agrees with. For read/write the RFC's figure is about 1% in TPS, which this run's TPS is too noisy to check (see below); the 2026-12-07 rerun checks it.
- **CPU time, TPS and latency** varied by more than the effect being measured on this VM. On read/write, throughput moves by up to 8 times within the same pair, with or without the guard: it falls in pair 1 (667, 547, 365, 338 TPS) and rises in pair 3 (85.9, 401.0, 651.5, 680.3 TPS). The cause was not determined. These figures are reported for completeness only.
- **The script exited non-zero:** its p99 check fails when the median p99 change reaches the 1.8% histogram resolution on any workload, and the read/write median was +12.33% (pairs −33.43% to +60.47%). Given the run-to-run swings above, this run cannot attribute that change to the guard.
- Most of the remaining cost is MySQL's own event dispatch to a subscribed component, which a component cannot reduce (RFC 0001 §10).

## Reproduce

```sh
# askdba/mysql-mcp-server, with the release binary in ./mysql-mcp-server
BIN=./mysql-mcp-server scripts/smoke-mcp-http.sh 26.10        # also 8.0, 8.4, 9.7, mariadb:11.4, ...
# askdba/mysql-mcp-components
# pinned to the digests above: the :26.10 and :26.10.0 tags move with later releases
IMG=ghcr.io/askdba/mysql-mcp@sha256:f5f94a751149dc4fd1f56b7e41a99b0c32185ab1762548ab0f405ef402abdf01
scripts/test-mysql-mcp-image.sh "$IMG"
cid=$(docker create "$IMG")
mkdir -p guard && docker cp "$cid:/usr/lib64/mysql/plugin/component_mcp_guard.so" guard/ && docker rm "$cid"
scripts/bench-mcp-guard.sh mysql@sha256:7b16ec7caa94ca7e92f4c5ec287de69d2e8738db056ceb629022951a6f6d910b guard 5 2 30 8
```

Instructions per transaction need `sudo -n perf` (passwordless sudo and `perf` on the host). Without it the script still runs but reports 0 instructions and no instr/txn line: check that the log has `instr/txn` lines before comparing with these results.
