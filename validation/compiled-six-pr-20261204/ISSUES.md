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

# Compiled six-PR integration: findings and recovery

## Delivered source corrections

Both new defects belong to AMBARI-26691, with separate topic commits.

1. **ZooKeeper clients received unsupported STOP commands during Kerberos disable.** Request40 completed22 tasks, failed client tasks316/318/320 with `Error: stop method isn't implemented`, then aborted11 later tasks. `Handler.addStopZookeeperStage()` iterated every ZooKeeper component. Skip `isClientComponent()` while retaining daemon STOP and legitimate client DISABLE_SECURITY hooks. Request43 completed33/33. Read-only PostgreSQL records bind cluster2/request43/task405 to `custom_command_name=DISABLE_SECURITY`; no client STOP remains. The isolated Java regression verifies the exact server target/host and rejects client-host access; it passed with zero Checkstyle violations.
2. **BIGTOP Hive rejected the legitimately cleared ZooKeeper principal after disabling Kerberos.** Request44 failed HCAT tasks418/425/432 importing params.py: `ZooKeeper Kerberos service name contains unsafe characters`. The module validated the principal unconditionally, although the native disable workflow clears it. Use the default ZooKeeper service user outside Kerberos; retain strict validation and custom service names when Kerberos is enabled. Request46 completed38/38, including the former client failures. Three added cases cover cleared values, valid custom service names and invalid secure names.34 isolated Python tests and37 combined-branch tests passed; Ruff passed.

Integration commits:4ffe4cffa4 and7a3a1721f2. Standalone branch AMBARI-26691
contains cherry-picks42cbcde497 andf59b6b4608, based on upstreamfffc0b8e16.
The four changed source/test files are byte-identical between the branches.
Complete isolated Maven RAT passed.

## Local workflow and environment corrections

| Observation | Cause | Recovery and evidence |
| --- | --- | --- |
| System disk had about2.4GB free; previous NodeManagers were UNHEALTHY | Historical build cache on the root filesystem | Moved the owned20GB Bigtop run to the second disk, preserved the old path as a symlink, checked no running container mounted it. Root free space recovered to about22GB. Restored the NodeManager threshold from the prior99.5 test value to its98.0 default. All3 nodes RUNNING. Original RPMs/backups retained. |
| First explicit Agent start returned255, `ambari-agent already running` | systemd automatically started agents when containers restarted | Verified actual service units, byte hashes and recent native Agent heartbeats; no second process launched. |
| A resource copy created an extra resources/resources directory | Normalizing a Path removed the intended trailing `/.` | Re-copied generated directory contents to the correct resource paths, removed only the newly created duplicate, retained existing UI/views, restarted Server and verified every relevant installed file against the assemblies. |
| PUT KDC credential returned404 after Server restart | Temporary credentials intentionally live only in Server memory | Check the credential resource and POST when absent, PUT when present; resupply the private value in memory. Secrets are not published. |
| Request38 RM ACL migration timed out before SyncConnected | The test stopped ZooKeeper with all other services before disabling Kerberos | Read the native disable wizard ordering: start ZooKeeper, stop other services, disable. Restored ZooKeeper. The subsequent failure was the separate source client-STOP defect above. Failed requests retained. |
| Request42 failed SASL with KeeperException.AuthFailedException | Docker restart rewrote /etc/hosts; peer IP reverse lookups returned Docker container names instead of Kerberos FQDNs | Restored the generated4-host map and verified forward/reverse lookup on all4 containers. Integrated the refresh after future controlled restarts. Request43 completed. SASL settings and credentials were preserved. |
| Request49 rejected embedded HBase regionserver PID71330 as an unexpected command line | A startup identity observation was transient; its exact intermediate argv was not captured | Subsequent kernel observation of the same PID showed the expected HRegionServer, proc token and yarn-ats UID. The normal retry recovered the existing process and request50 completed10/10. Identity checks stayed enabled. No speculative source fix or definite startup-race cause is claimed. |
| Initial audit collection lacked the last Hive restore event | Native audit file publication was asynchronous | Re-read the native audit observations after publication. All10 secure and8 plain distinct events matched exact users/resources/policy IDs/versions/results. Access tests were already successful. |
| Three Hive components reported stale configuration after managed enable | New generated configuration tags remained unapplied | Native scoped restart request51 completed3/3; repeated allow/deny for both services passed, stale_configs=0. |
| Initial strict alert check used the run_now submission timestamp | The public result has no per-dispatch batch identifier and an already-fresh OK observation can predate a manual submission | Record current authoritative alert states after completed managed activation request48. Explicitly retain that exact run_now batch correlation is unavailable. Five relevant HTTP/JMX/HBase alerts are OK; no definition was disabled or altered. |

## Build and test-tool corrections

- Original six-PR Server/Agent build succeeded in4:05 using Maven directory assemblies. Stable ecosystem RPMs were reused; UI compilation was skipped because the PRs contain no UI changes and existing built assets were retained.
- An exploratory install invocation also generated existing static-analysis reports; it completed successfully. Subsequent iterations used package and focused test phases.
- The new Java test initially lacked a RequestResourceFilter import, then failed ImportOrder. Added the import in sorted order; the final isolated test and Checkstyle passed.
- A reactor-wide focused test attempt invoked the unrelated Admin UI test hook despite skipping UI compilation. Ran the focused Server module against the successfully installed reactor dependencies instead.
- An isolated Python invocation accidentally included TestHiveHookProperties, which belongs to PR4278 and is absent from the standalone base. The corrected isolated command runs TestHiveConfigurationBigtop and TestHiveChecksBigtop:34 pass.
- The Agent updates mutable cache `.hash` sidecars. Final byte verification excludes these and __pycache__, records the exclusion explicitly, and checks5291 product files:1352 on Server and1313 on each Agent, zero missing/mismatched files.
- A read-only database probe initially omitted the Ambari schema; corrected it to ambari.host_role_command/ambari.stage. No database writes were used to force task or workflow success.
- Public Jenkins metadata briefly failed with a proxy TLS EOF; subsequent reads verified SUCCESS at each exact head for all six original PRs.

## Final acceptance

BIGTOP3.3.0 / Rocky8, realmRANGERCOMPAT.TEST. Existing Hadoop3.3.6/Hive3.1.3
and uploaded Ranger2.4.0 RPMs; the stack advertises Ranger2.6.0, which was not
binary-tested. Final source7a3a1721f2 contains the six PR heads and both26691 fixes.

- 8 plain authorization cases, 12 Kerberos identity/authorization cases, 18 native audit matches.
- Anonymous WebHDFS 401/Negotiate; Hive rejects PLAIN without a password being sent.
- Ordinary ticket-cache hdfs and Beeline clients pass; post-refresh allow/deny repeats pass.
- 3 RUNNING supervised NodeManagers with yarn-owned native databases, no manual bootstrap in either mode; 3 live DataNodes with root-owned secure PID files and hdfs processes.
- 3 HEALTHY hosts; 20 STARTED + 24 INSTALLED components; 0 stale configs; 0 active requests.
- 61 OK alerts. 7 genuine capacity CRITICAL alerts retained. 1 existing Ranger password-check UNKNOWN explicitly skips Kerberos; manual valid-password 200 and invalid-password 401 were verified.

Backups remain under /var/lib/libvirt/images/ambari-validation-20261204/backups,
mode0700 with0600 files. No unrelated containers or protected m42 tasks were changed.
