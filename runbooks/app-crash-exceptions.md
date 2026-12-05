---
id: app-crash-exceptions
title: Unhandled exceptions and application crashes
category: application
keywords: unhandled exception, Traceback, NullPointerException, TypeError, KeyError, panic, segmentation fault, stack trace, 500 Internal Server Error, uncaught exception, crash, fatal error
---

# Unhandled exceptions and application crashes

## When to use

The application throws unhandled exceptions or crashes and the errors do not match a more specific runbook.

## Steps

1. Find the first stack trace in the logs and note the exception type, the file and line, and the request or job that triggered it.
2. Check how many requests fail with this exception and whether the count is growing, using the error tracking dashboard.
3. Check whether a deploy or config change went out just before the first exception: `kubectl -n <namespace> rollout history deployment/<deployment>`
4. If a deploy started it, roll back: `kubectl -n <namespace> rollout undo deployment/<deployment>`
5. If one input or feature triggers it, turn that feature off with its feature flag while the fix is written.
6. Open a bug for the service owner with the stack trace, the first timestamp and a sample request ID.

## Escalate

Page the service's owning team if the error rate is above 5 percent.
