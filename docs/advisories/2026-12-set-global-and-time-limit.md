# Advisory 2026-12: `SET@@global` and other spellings pass the guard's `SET GLOBAL` and time-limit checks

- **Published:** 2026-12-30
- **Affects:** `component_mcp_guard` 1.0.0 and the 1.0.0 release candidates (the guard's code is the same in all three), including the `ghcr.io/askdba/mysql-mcp` images:
  1. `SET GLOBAL` / `SET PERSIST` under `mcp.read_only`, when an MCP account holds `SYSTEM_VARIABLES_ADMIN` or `SUPER` (directly or through a role);
  2. `mcp.max_execution_time_ms`, when it is set (the default, 0, sets no limit).
- **Severity:** 1 is medium for an account with that privilege, and does not affect default deployments, whose MCP accounts do not hold it. 2 is low (a `SELECT` runs past the limit; no data is exposed or changed).
- **Fix:** 1 by a grant change (below). 2 has no configuration fix in 1.0.0. The guard's fixes for both ([#19](https://github.com/askdba/mysql-mcp-components/pull/19)) are merged on `main` and are not in a release yet.

## Summary

Two of the guard's rules are decided from the statement text, and 1.0.0 reads some spellings differently from the server.

### 1. `SET GLOBAL` under `mcp.read_only`

`mcp.read_only` allows `SET` of session and user variables and refuses `SET GLOBAL`, `SET PERSIST`, `SET PERSIST_ONLY`, `@@global.` and `@@persist.`. Written without a space after `SET`, as in `SET@@global.max_connections = 152` or `SET@@persist.…`, the statement is not recognised and is not refused. The server's own privilege check still applies: without `SYSTEM_VARIABLES_ADMIN` (or `SUPER`) the statement fails with error 1227, so an MCP account that lacks them gains nothing.

An MCP account that does hold the privilege can therefore change and persist global server settings although `mcp.read_only` is on. In the test, `SET GLOBAL max_connections = 152` was refused (error 1290) and `SET@@global.max_connections=152`, `SET@@persist.max_connections=153` and `SET@@global.read_only=ON` took effect (8.4.13 and 26.10.0 images). The guard's own settings are not affected: `SET@@global.mcp.read_only=OFF` was refused for lack of `MCP_ADMIN` (error 1227), which is checked on the variable, not on the text.

### 2. `mcp.max_execution_time_ms`

The guard sets an MCP session's `max_execution_time` to the limit and refuses statements that would raise it. 1.0.0 does not refuse these, with a limit of 2000 ms:

| Form | 8.4 | 9.7, 26.10 |
|---|---|---|
| The optimizer hint `SET_VAR(max_éxecution_time = 0)` (or a value above the limit): the server compares variable names without regard to accents | that statement runs without the limit | that statement runs without the limit |
| ``SET `max_execution_time` = 0`` (the name quoted), ``SET `max_execution_time ` = 0`` (quoted, trailing space), `SET max_éxecution_time = 0`, `SET@@max_execution_time=0` | the session has no limit from then on | accepted, but the guard sets the limit again at the session's next statement, so nothing runs past it |

`SELECT /*+ SET_VAR(max_éxecution_time=0) */ SLEEP(4)` ran for 4 seconds on all three images, where `SELECT SLEEP(4)` stopped after 2. On 8.4.13 each `SET` form left `@@max_execution_time` at 0 and the following `SELECT SLEEP(4)` ran for 4 seconds; on 9.7.4 and 26.10.0 the value was 2000 again at the next statement.

What an account gains is `SELECT` statements that run for as long as it likes: load, not access. In 1.0.0 the limit covers top-level `SELECT` statements only, as documented, so `DO` and `CALL mysql_mcp.*` were never limited by it. A `SELECT` that calls a stored function, `SQL SECURITY DEFINER` or not, is limited like any other.

## Who is exposed

Any client of an MCP account: mysql-mcp-server, a direct MySQL client that logs in as the account, and the `component_mcp` HTTP endpoint (`run_query`). The tests above used a direct client. We did not test what mysql-mcp-server's own statement validator or the endpoint lets through; as with any client-side check, do not count on it.

## Check your deployment

1. For each MCP account (holding `MCP_USER`), list its grants with its roles expanded: `SHOW GRANTS FOR 'mcp'@'%';`, then, if that lists roles or `@@mandatory_roles` is not empty, `SHOW GRANTS FOR 'mcp'@'%' USING 'role1'@'%', 'role2'@'%';` naming every one. The account is affected by 1 if the result includes `SYSTEM_VARIABLES_ADMIN`, `SUPER` or `ALL PRIVILEGES ON *.*`. (An account granted `ALL PRIVILEGES ON *.*` after the guard was installed also holds `MCP_ADMIN` and is not guarded at all.) `PERSIST_RO_VARIABLES_ADMIN` adds `SET PERSIST_ONLY`.
2. `SELECT @@mcp.max_execution_time_ms;` If it is 0, 2 does not apply: there is no limit to lift.

## Remediation

- **1:** revoke the privilege from the account or from the role that carries it: `REVOKE SYSTEM_VARIABLES_ADMIN ON *.* FROM 'mcp'@'%';` (and `SUPER`, `PERSIST_RO_VARIABLES_ADMIN`). Then end the account's existing connections (`KILL CONNECTION`, or restart the client's connection pool), as after any change to its privileges. MCP accounts should be `SELECT`-only. If such an account was used by untrusted clients, compare the global variables and `performance_schema.persisted_variables` with what you expect.
- **2:** in 1.0.0, treat `mcp.max_execution_time_ms` as a default that a client can lift, not as a bound. The time limits that do not depend on the session variable are not affected by these forms: mysql-mcp-server's `MYSQL_QUERY_TIMEOUT_SECONDS` and the endpoint's `mcp_http.query_timeout_seconds` (default 30). On 9.7 and 26.10 only the `SET_VAR` hint form works, one statement at a time. Upgrade when a release with the fix is published: it refuses these forms and every `SET` or `SET_VAR` of a variable whose name has a non-ASCII character while a limit is set.

## Credit

Found in the review of the security audit by David Busby ([#19](https://github.com/askdba/mysql-mcp-components/pull/19)); checked against 1.0.0 for [#29](https://github.com/askdba/mysql-mcp-components/issues/29).
