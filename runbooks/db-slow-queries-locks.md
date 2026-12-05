---
id: db-slow-queries-locks
title: Slow queries, lock waits and replication lag
category: database
keywords: slow query, lock wait timeout, deadlock detected, statement timeout, canceling statement due to statement timeout, replication lag, replica behind, Lock wait timeout exceeded, query took
---

# Slow queries, lock waits and replication lag

## When to use

Database calls get slow or time out, or writes fail with lock errors. Typical log lines: "canceling statement due to statement timeout", "deadlock detected", "Lock wait timeout exceeded", "replica is N seconds behind".

## Steps

1. Note which queries or tables appear in the timeout and deadlock errors, and when they started.
2. Find sessions that are blocked and the session blocking them: `psql -h <db-host> -U <admin-user> -d <database> -c "SELECT pid, pg_blocking_pids(pid) AS blocked_by, left(query, 80) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0;"`
3. Check replication lag on each replica: `psql -h <replica-host> -U <admin-user> -d postgres -c "SELECT now() - pg_last_xact_replay_timestamp() AS replication_lag;"`
4. Check whether a migration or batch job started just before the slowdown: `kubectl -n <namespace> get jobs --sort-by=.status.startTime`
5. Pause or cancel the batch job or migration that holds the locks, after its owner agrees: `kubectl -n <namespace> delete job <job-name>`
6. If one blocking session is stuck, cancel its query first and terminate it only if cancelling fails: `psql -h <db-host> -U <admin-user> -d <database> -c "SELECT pg_cancel_backend(<pid>);"`

## Escalate

Page Database Reliability for replication lag over 5 minutes or any data-loss risk.
