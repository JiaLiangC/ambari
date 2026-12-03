<!--
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements. See the NOTICE file distributed with this
work for additional information regarding copyright ownership. The ASF
licenses this file to You under the Apache License, Version 2.0.
-->

# BIGTOP 3.6.0 follow-up review evidence

This branch retains selected redacted runtime observations and screenshots for
three independent source-fix proposals based on the merged BIGTOP 3.6.0 stack:

| Issue | Scope | Isolated branch checks |
| --- | --- | --- |
| [AMBARI-26685](https://issues.apache.org/jira/browse/AMBARI-26685) | Fresh provisioning: MapReduce configuration ownership, curl-minimal reuse, Hive whitespace hooks | 25 tests |
| [AMBARI-26686](https://issues.apache.org/jira/browse/AMBARI-26686) | Empty optional Ranger SSL credentials | 6 tests |
| [AMBARI-26687](https://issues.apache.org/jira/browse/AMBARI-26687) | Secure DataNode logging/identity and RM's managed ZooKeeper quorum | 215 tests |

[Source-validation metadata](source-validation.json) records exact branch heads
and commands. Runtime records come from one fresh Rocky Linux 9 test deployment
with all three fix sets applied together. The isolated branch tests and combined
runtime results must be interpreted separately.

[CI follow-up](ci-follow-up.md) documents the license-gate failures and the
shared-temporary-directory race encountered by concurrent Jenkins builds,
including public logs, timestamps, fixes, and regression commands.

## Before/after records

- [Duplicate yarn-env initialization failure](installation/install-fresh-cluster-receipt.json) and [corrected ownership](installation/mapreduce-config-ownership-after.json).
- [curl package conflict](installation/request10-task-57-failure.json).
- [Hive's initiating hook exception](installation/hive-schema-query-failure.json) and [successful SELECT 1](installation/hive-baseline-select-one.json).
- [Empty optional credential failure](ranger/request17-task-230-failure.json) and [successful authorizer activation](ranger/restart-ranger-plugins-with-optional-ssl-credentials-current.json).
- [Privileged DataNode GC output](kerberos/secure-datanode-log-tail.json) and [real process/PID ownership](kerberos/secure-datanode-process-identity.json).
- [RM's incorrect ZooKeeper endpoint](kerberos/resource-manager-zookeeper-address-before.json) and [actual authentication failure](kerberos/resource-manager-after-canonical-host-restart.json).
- [Authenticated infrastructure readiness](kerberos/SECURE-INFRASTRUCTURE-acceptance.json).

## Access acceptance

[HDFS](kerberos/HDFS-KERBEROS-acceptance.json) and
[Hive](kerberos/HIVE-KERBEROS-acceptance.json) each passed six Kerberos cases:
allowed principal, denied principal, no ticket, spoofed username hint, live
revocation and restoration. [Native Ranger audit records](kerberos/KERBEROS-AUDIT-acceptance.json)
match the ten authorization cases by service/resource/user/result and exact
policy IDs/versions. Requests without credentials stop before authorization.

[Protocol-level checks](kerberos/UNAUTHENTICATED-ENDPOINTS-acceptance.json)
confirm anonymous WebHDFS returns 401/Negotiate and Hive rejects PLAIN SASL.
[Native hdfs/Beeline acceptance](kerberos/NATIVE-CLIENTS-acceptance.json) uses
ordinary ticket caches. [Final state](kerberos/FINAL-KERBEROS-acceptance.json)
records three healthy hosts, 38 intended component states and zero stale configs.

## Screenshots

Files prefixed `ambari-` and `ranger-*-policy` are captures of the actual running
applications. Files ending `recorded-evidence.png` capture HTML reports generated
from the saved structured records; their HTML sources are under `reports/`.
They are summaries of recorded observations, not captures of a historical
failure screen. Passwords, key material, ticket bytes and browser storage were
excluded.

## Visible monitoring follow-up

The live Ambari UI has active alert-worker errors: its background thread lacks
the resource-management `Environment` needed by private Kerberos-cache setup.
The reported alert states remain visible in the screenshots and are saved in
[the follow-up record](follow-ups/kerberos-alert-context.json). The access tests
and service/process checks above do not assert that alert monitoring passed.
This separate monitoring defect is outside these three source-fix proposals.
The UI's Kerberos read-only fields also show descriptor templates; actual realm
and principal identities are taken from API/ticket observations, not those labels.

No new component build or full Ambari Maven build is claimed. Local derivative
images/RPM payloads are not published here; this branch is a review evidence
archive rather than a self-contained cluster installer. Raw private traces,
passwords, keytabs, ticket caches, KDC databases and unrestricted logs are omitted.
