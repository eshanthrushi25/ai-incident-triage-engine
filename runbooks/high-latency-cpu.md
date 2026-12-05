---
id: high-latency-cpu
title: High latency, CPU saturation and thread pool exhaustion
category: performance
keywords: slow, latency, p99, response time, CPU throttling, high CPU, thread pool exhausted, RejectedExecutionException, queue full, backlog, consumer lag, request timeout, too slow, saturation
---

# High latency, CPU saturation and thread pool exhaustion

## When to use

Requests get slow or time out without hard errors: high p99 latency, "RejectedExecutionException", "queue is full", "worker timeout", or growing consumer lag.

## Steps

1. Find when latency started to rise and which endpoints are slowest, using the latency dashboard.
2. Check CPU and memory use of the service pods: `kubectl -n <namespace> top pods -l app=<app-label>`
3. Check whether the pods are being CPU-throttled or are hitting their limits: `kubectl -n <namespace> describe pod <pod-name>`
4. Check whether traffic rose at the same time, or a dependency such as the database got slower.
5. Add replicas to absorb the load: `kubectl -n <namespace> scale deployment/<deployment> --replicas=<count>`
6. If a deploy started it, roll back: `kubectl -n <namespace> rollout undo deployment/<deployment>`

## Escalate

Page Site Reliability (SRE) if latency stays above the target for 15 minutes.
