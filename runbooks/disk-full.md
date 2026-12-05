---
id: disk-full
title: Disk full or disk pressure
category: infrastructure
keywords: No space left on device, ENOSPC, disk full, DiskPressure, disk quota exceeded, write failed, filesystem full, inode, volume full, evicted
---

# Disk full or disk pressure

## When to use

Writes fail with "No space left on device" or "ENOSPC", or nodes report "DiskPressure" and pods are evicted.

## Steps

1. Find which host, node or volume is full from the first "No space left on device" error.
2. Check free space and free inodes on the affected host: `df -h && df -i`
3. Find the largest directories under the data or log path: `du -xh <path> --max-depth=2 | sort -rh | head -20`
4. Check nodes that report disk pressure: `kubectl describe nodes | grep -i -A2 diskpressure`
5. Remove rotated or compressed old logs only, never live data files: `find <log-path> -name "*.gz" -mtime +7 -delete`
6. If the volume is still above 90 percent, expand it or move the workload, following the storage team's change process.

## Escalate

Page Platform Infrastructure if a database volume is full.
