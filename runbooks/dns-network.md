---
id: dns-network
title: DNS failures, connection refused and network timeouts
category: network
keywords: Name or service not known, Temporary failure in name resolution, NXDOMAIN, no such host, getaddrinfo, ECONNREFUSED, Connection refused, ETIMEDOUT, connect timeout, no route to host, connection reset by peer, ECONNRESET, network unreachable
---

# DNS failures, connection refused and network timeouts

## When to use

Services cannot reach each other: "Temporary failure in name resolution", "no such host", "Connection refused", "connect timeout", "connection reset by peer".

## Steps

1. From the first error, note the source service, the target host or IP and the port.
2. Test name resolution from inside the affected namespace: `kubectl -n <namespace> run dns-check --rm -it --image=busybox:1.36 --restart=Never -- nslookup <target-host>`
3. Check that the target service has ready endpoints: `kubectl -n <namespace> get endpoints <service-name>`
4. Check that the cluster DNS pods are healthy: `kubectl -n kube-system get pods -l k8s-app=kube-dns`
5. Test the connection to the target port from the source side: `kubectl -n <namespace> run net-check --rm -it --image=busybox:1.36 --restart=Never -- nc -zv -w 5 <target-host> <port>`
6. Check whether a network policy or firewall change went out just before the first error, and roll it back if it did.

## Escalate

Page Network Engineering if more than one service or zone is affected.
