---
id: memory-oom
title: Out of memory and OOMKilled containers
category: infrastructure
keywords: OOMKilled, out of memory, OutOfMemoryError, Java heap space, MemoryError, Cannot allocate memory, memory limit, exit code 137, killed process, memory leak, GC overhead limit exceeded
---

# Out of memory and OOMKilled containers

## When to use

Containers restart with exit code 137 or reason "OOMKilled", or the application logs "java.lang.OutOfMemoryError", "MemoryError" or "Cannot allocate memory".

## Steps

1. Confirm which pods were killed for memory and how often: `kubectl -n <namespace> get pods -o custom-columns=NAME:.metadata.name,RESTARTS:.status.containerStatuses[0].restartCount,REASON:.status.containerStatuses[0].lastState.terminated.reason`
2. Compare current memory use with the limit: `kubectl -n <namespace> top pods -l app=<app-label>`
3. Check whether memory grew slowly (a leak) or jumped after a deploy or a traffic spike, using the memory dashboard for the last 24 hours.
4. If a deploy started it, roll back: `kubectl -n <namespace> rollout undo deployment/<deployment>`
5. As a short-term fix, add replicas to spread the load: `kubectl -n <namespace> scale deployment/<deployment> --replicas=<count>`
6. Open a ticket for the owning team with the heap dump or memory profile and the time the growth began.

## Escalate

Page Platform Infrastructure if nodes, not just pods, are running out of memory.
