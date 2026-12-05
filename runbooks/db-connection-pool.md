---
id: db-connection-pool
title: Database connection pool exhausted
category: database
keywords: connection pool, pool exhausted, QueuePool limit, too many connections, remaining connection slots, timeout acquiring connection, HikariPool, Connection is not available, sqlalchemy.exc.TimeoutError, psycopg2.OperationalError, max_connections
---

# Database connection pool exhausted

## When to use

Requests fail or hang while the application waits for a database connection. Typical log lines: "QueuePool limit of size N overflow M reached", "FATAL: too many connections", "remaining connection slots are reserved", "HikariPool - Connection is not available, request timed out".

## Steps

1. Find the first pool timeout in the application logs and note its timestamp and the service that logged it.
2. Count connections on the primary by state: `psql -h <db-host> -U <admin-user> -d postgres -c "SELECT state, count(*) FROM pg_stat_activity GROUP BY state;"`
3. List the oldest open transactions, which usually hold connections: `psql -h <db-host> -U <admin-user> -d postgres -c "SELECT pid, now() - xact_start AS age, state, left(query, 80) FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY age DESC LIMIT 10;"`
4. Check whether a recent deploy changed the pool size or added a slow query: `kubectl -n <namespace> rollout history deployment/<deployment>`
5. If one deploy caused it, roll it back: `kubectl -n <namespace> rollout undo deployment/<deployment>`
6. If idle-in-transaction sessions are holding connections, end them after the database owner agrees: `psql -h <db-host> -U <admin-user> -d postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle in transaction' AND now() - state_change > interval '5 minutes';"`
7. Watch the pool error rate for 10 minutes and confirm it returns to normal before closing the incident.

## Escalate

Page Database Reliability if connections stay at the limit after the rollback.
