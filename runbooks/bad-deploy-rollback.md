---
id: bad-deploy-rollback
title: Errors after a deploy or config change
category: deployment
keywords: deploy, deployment, rollout, release, new version, image, config change, feature flag, CrashLoopBackOff, Back-off restarting failed container, readiness probe failed, ImagePullBackOff, migration failed
---

# Errors after a deploy or config change

## When to use

Errors start within minutes of a deploy, a config change or a feature flag change, or new pods fail to start ("CrashLoopBackOff", "ImagePullBackOff", "Readiness probe failed").

## Steps

1. Compare the time of the first error with the time of the last deploy or config change.
2. List recent rollouts for the service: `kubectl -n <namespace> rollout history deployment/<deployment>`
3. Check whether new pods are crashing or failing their probes: `kubectl -n <namespace> get pods -l app=<app-label> -o wide`
4. Read the logs of the previous container of a crashing pod: `kubectl -n <namespace> logs <pod-name> --previous --tail=200`
5. Roll back to the last good version: `kubectl -n <namespace> rollout undo deployment/<deployment>`
6. Confirm the rollback finished and the error rate is falling: `kubectl -n <namespace> rollout status deployment/<deployment> --timeout=5m`
7. Freeze further deploys of this service until the cause is understood, and tell the release channel.

## Escalate

Ask Release Engineering for help if the rollback itself fails.
