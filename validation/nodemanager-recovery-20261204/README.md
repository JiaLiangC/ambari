<!--
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements. See the NOTICE file distributed with this
work for additional information regarding copyright ownership. The ASF
licenses this file to You under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance with the License.
You may obtain a copy of the License at
http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
-->

# AMBARI-26690: Restore NodeManager recovery directory after security cleanup

Changing the security mode removes the recovery directory after Ambari has
created it. Its root-owned mode0755 parent prevents the yarn daemon from
recreating it. The original [native failure](before-native.json) reports a
missing `yarn-nm-state/LOCK` during recovery initialization.

```mermaid
flowchart TD
  A[Create yarn-owned recovery directory] --> B[Detect security-mode transition]
  B --> C[Remove old recovery directory and database]
  C --> D[Fix: recreate yarn-owned recovery directory]
  D --> E[Start NodeManager with supervised=true]
  E --> F[Hadoop initializes its native recovery database]
  F --> G[Normal restart preserves and reopens database]
```

The fix is seven added source lines using the existing hardened directory
helper. It preserves old-state cleanup and does not modify configuration,
daemon arguments, or database contents. An earlier assumption that supervised
mode prevents database creation was incorrect; the problem is directory
ownership and lifecycle ordering. Merely retrying configuration can also
recreate the directory, which explains the historical manual workaround.

## Reviewable observations

- [Patched security-reset start](reset-acceptance.json): request33/task completes; the actual process runs as yarn, the native CURRENT file is yarn-owned, and both rendered and desired supervised=true. No command-line override or additional bootstrap marker is used.
- [Normal restart](restart-acceptance.json): request35 completes, the process restarts with supervised=true and the native database is present.
- [Source and focused checks](source-validation.json): isolated branch starts at upstream trunk, 199 focused tests, Ruff, and complete Maven RAT reactor passed. Runtime uses the combined integration branch with the previous Ranger/Kerberos fixes.
- Both transitions are covered by focused filesystem tests. Runtime explicitly re-arms the security-mode marker on one stopped test NodeManager; it does not toggle the entire cluster's Kerberos state again. The original failure came from a full Kerberos-enable workflow.

## Material environment limitation

The shared host disk had only approximately2.6GB free on a915GB filesystem
during this follow-up. All three NodeManagers register with ResourceManager,
but its native API reports **UNHEALTHY** because disk use exceeds the existing
99.5% test threshold. These records deliberately retain `cluster_healthy=false`
and the native health reports. This validates the recovery/startup correction;
it does not claim a healthy-capacity cluster or successful YARN workloads.
No threshold was raised or alert suppressed for this follow-up.

An initial exploratory launch failed with a bind error on45454 after creating
its database. A subsequent reset reproduced the missing-directory failure.
The final source and PR contain only directory recreation, not the discarded
launch-override experiment.

Runtime: BIGTOP3.3.0, Rocky8, Hadoop3.3.6, existing RPMs. No Ambari RPM or
ecosystem component was rebuilt. The shared package is inherited by other
BIGTOP stacks; no full3.6.0 cluster rerun is claimed.

[Earlier full Ranger/Kerberos acceptance and genuine UI screenshots](../bigtop330-20261203/README.md)
are historical evidence from December3, not a claim about current disk health.
