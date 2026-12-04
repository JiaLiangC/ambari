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

# Compiled six-PR Ranger/Kerberos integration

PRs [4278](https://github.com/apache/ambari/pull/4278),
[4279](https://github.com/apache/ambari/pull/4279),
[4280](https://github.com/apache/ambari/pull/4280),
[4281](https://github.com/apache/ambari/pull/4281),
[4282](https://github.com/apache/ambari/pull/4282), and
[4283](https://github.com/apache/ambari/pull/4283) were merged into a fresh
branch, compiled, and deployed as Maven Server/Agent directory assemblies.
The four test containers were restarted. No Ambari or ecosystem RPM was built.

The first clean six-PR build completed in **4:05** at
`e500b448a6d3c7c556a9d83b3ace02d44b08d77c`. All six exact heads have
[successful official Jenkins results](SIX-PR-CI-results.json).
The [initial source manifest](source-manifest.json) binds those heads to the
build. Existing compiled UI assets and live configuration were retained;
these PRs contain no UI changes.

## Additional defects found and fixed

The full disable/re-enable workflow exposed two further source defects, grouped
under [AMBARI-26691](https://issues.apache.org/jira/browse/AMBARI-26691):

| Trigger | Before | Source correction | After |
| --- | --- | --- | --- |
| Disable Kerberos with ZooKeeper client placements | Request40: client STOP tasks316/318/320 fail with `stop method isn't implemented` | Exclude client components from the ZooKeeper STOP stage; retain server STOP and legitimate client security hooks | Request43 completes33/33; [persisted command identities](disable-task-command-contract.json) show client DISABLE_SECURITY, no client STOP |
| Start BIGTOP Hive after native disable clears the ZooKeeper principal | Request44: HCAT tasks418/425/432 fail importing params with `ZooKeeper Kerberos service name contains unsafe characters` | Ignore that irrelevant principal outside Kerberos; keep strict secure-mode validation and valid custom service names | Request46 completes38/38; all three former failures succeed |

[Before failures](source-failures.json) contain exact request/task IDs and errors.
The standalone AMBARI-26691 branch contains only these two topic commits,
four files, based on upstream trunk. Its source/test files match the combined
runtime branch. **34 isolated Python tests, the focused Java disable test,
Checkstyle, Ruff, and complete RAT passed**. [Source/test provenance](source-validation.json)
binds the isolated checks to the runtime source files.

```mermaid
flowchart TD
  A[Start ZooKeeper and stop other services] --> B[Disable security hooks and migrate ACLs]
  B --> C[Stop ZooKeeper servers; exclude clients]
  C --> D[Update configs and remove managed identities]
  D --> E[Start non-Kerberos Hive with cleared principal accepted]
  E --> F[Verify Ranger allow, deny, revoke and restore]
  F --> G[Enable managed Kerberos and restart services]
  G --> H[Verify tickets, spoof resistance, live policies and native audits]
```

The final [source manifest](source-manifest-final.json) and
[artifact hashes](final-build-artifacts.json) identify the six PRs plus both
new fixes at `7a3a1721f2542fe7a9d0b6f965853746b7f2ce24`.
[Installed byte verification](FINAL-COMPILED-DEPLOYMENT-acceptance.json)
checks 5,291 product files: 1,352 Server files and 1,313 per Agent.
Mutable Agent `.hash` sidecars and `__pycache__` are explicitly excluded.

## Native validation results

- [Managed disable](DISABLE-KERBEROS-acceptance.json): request43 completed33/33; native Hadoop authentication became simple and Hive authentication NONE.
- [Plain HDFS](HDFS-enforcement-acceptance.json) and [plain Hive](HIVE-enforcement-acceptance.json): 8 allow/deny/live-revoke/restore cases; [8 exact native audit matches](AUDIT-acceptance.json). The HDFS allow case works despite POSIX000; the explicit deny works despite world-readable data. Plain mode is an authorization test, not strong identity authentication.
- [Managed enable](ENABLE-KERBEROS-acceptance.json): request48 completed9/9.
- [Kerberos HDFS](HDFS-KERBEROS-acceptance.json) and [Kerberos Hive](HIVE-KERBEROS-acceptance.json): 12 cases covering allowed/denied tickets, no ticket, username spoofing, live revoke and restoration; [10 native audit matches](KERBEROS-AUDIT-acceptance.json).
- [Native endpoints](UNAUTHENTICATED-ENDPOINTS-acceptance.json): anonymous WebHDFS401/Negotiate; Hive rejects PLAIN SASL without sending a password. [Ordinary ticket-cache clients](NATIVE-CLIENTS-acceptance.json) successfully run hdfs and Beeline.
- [Plain](PLAIN-NODEMANAGER-acceptance.json) and [secure](KERBEROS-NODEMANAGER-acceptance.json) NodeManager recovery: all3 register RUNNING, keep supervised=true and the98.0 default disk threshold, and create yarn-owned native databases without manual bootstrap. The transitions used the real managed workflow, not manually changed security markers.
- [Secure DataNodes](SECURE-DATANODE-IDENTITY-acceptance.json): root-owned PID files identify actual hdfs processes on all3 nodes. [Authenticated infrastructure](SECURE-INFRASTRUCTURE-acceptance.json) confirms3 live DataNodes and3 RUNNING NodeManagers.
- [Final acceptance](FINAL-COMPILED-INTEGRATION-acceptance.json):3 HEALTHY Rocky8 hosts,20 STARTED+24 INSTALLED components,0 stale configs,0 active requests. Post-refresh allow/deny was repeated for both services. Five native Kerberos HTTP/JMX/HBase alerts are OK with observations after completed activation.

Runtime uses **BIGTOP3.3.0 / Rocky8 / Hadoop3.3.6 / Hive3.1.3**, and the
user-supplied **Ranger2.4.0** RPMs. The stack advertises Ranger2.6.0; Ranger2.6
binaries were not tested. This is a restart and managed-security regression
on the existing test deployment, not a fresh reinstall of every package.
The original PRs' installation-only and3.6-specific paths retain their focused
test evidence; a full3.6 cluster rerun is not claimed.

## Qualifications and retained diagnostics

The final alert snapshot has **61 OK,7 genuine capacity CRITICAL,1 legacy
Ranger password-check UNKNOWN**. The latter deliberately skips Kerberos;
[manual credentials](RANGER-ADMIN-CREDENTIAL-acceptance.json) return200 with
the configured password and401 with an invalid password. Alert definitions
were not disabled or changed. Manual run_now was requested, but the protocol
does not expose a per-dispatch batch ID; the evidence establishes fresh native
states after activation, not exact run_now batch correlation.

One embedded HBase startup identity observation failed during request49.
The same PID subsequently had the expected HRegionServer identity, and the
normal retry request50 completed10/10. The intermediate argv was not captured;
no speculative race fix or weakened PID check is claimed. Request51 applied
the last3 Hive configuration changes, then post-refresh access checks passed.

[Operator issues](ISSUES.md) retain local DNS/credential/startup-order recovery,
original errors, build-tool corrections and source fixes. Docker restart
rewrote reverse-name mappings; all four containers' canonical FQDN mappings
were restored and verified before Kerberos validation.

## Genuine UI captures

These are unedited captures of the running deployment after validation.
The preserved UI still displays descriptor templates in some principal fields;
native API/ticket observations establish the actual realm. No UI interpolation
fix is claimed. Capacity alerts remain visible.

![Three healthy test hosts](screenshots/compiled-cluster-hosts.png)
![Managed Kerberos enabled](screenshots/compiled-kerberos-enabled.png)
![Ranger service running](screenshots/compiled-ranger-service.png)
![Native alert view with capacity alerts retained](screenshots/compiled-alerts.png)
