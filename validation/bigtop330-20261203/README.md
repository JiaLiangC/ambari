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

# BIGTOP 3.3.0 Ranger/Kerberos compatibility evidence

The three earlier fixes in Ambari PRs 4278/4279/4280 were combined and tested
on a fresh BIGTOP **3.3.0** Rocky Linux 8 cluster. Two additional source defects
were identified: [AMBARI-26688](https://issues.apache.org/jira/browse/AMBARI-26688)
(unwanted Infra Solr dependency) and
[AMBARI-26689](https://issues.apache.org/jira/browse/AMBARI-26689)
(missing resource-management Environment in Kerberos alert workers).

## Actual versions and scope

Hadoop 3.3.6, Hive 3.1.3, ZooKeeper 3.7.2 and Tez 0.10.2 were reused from
existing versioned EL8 RPMs. The user uploaded four already-versioned Ranger
**2.4.0-1.el8** RPMs; [header/SHA256 inventory](uploaded-rpm-inventory.json)
binds the exact inputs. The stack advertises Ranger 2.6.0-1; **Ranger 2.6.0
binaries were not tested**. No Ambari RPM or ecosystem component was rebuilt.
Only small acceptance-client programs were compiled. RPMs are not published here.

[Source validation](source-validation.json) records each independently based
PR head. Runtime evidence is from the **combined integration branch**, including
the three earlier proposals and both new corrections. It is not a claim that
each isolated PR alone supplies the complete installation/security fix set.

## Problems and before/after proof

- [Ranger installation before the dependency fix](retry-install-ranger33-after-repository-refresh-current.json): request12/task77 fails installing ambari-infra-solr-client despite both Solr flags false.
- [Installation after the dependency fix](install-ranger33-with-conditional-solr-dependency-current.json): request14 completes2/2 tasks. [Stack validation](stack33-valid-after-ranger-solr-dependency-fix.json) reports no errors.
- [Kerberos alert failures before the context fix](kerberos33-live-alerts-before-finalization.json) include missing Environment and failed cache rollback.
- [Native alert state after the context fix](kerberos33-alerts-after-env-fix-latest.json) has zero UNKNOWN. Real disk-capacity CRITICAL alerts remain visible; their alert thresholds were not suppressed.

## Access and final state

- Plain authentication: [HDFS](HDFS-enforcement-acceptance.json), [Hive](HIVE-enforcement-acceptance.json), and [8 native audit matches](AUDIT-acceptance.json). Each tests allow, deny, live revocation and restoration. HDFS allow overrides POSIX000, while explicit deny blocks world-readable data. These are authorization tests, not strong identity-authentication claims.
- Kerberos: [HDFS](HDFS-KERBEROS-acceptance.json), [Hive](HIVE-KERBEROS-acceptance.json), and [10 native audit matches](KERBEROS-AUDIT-acceptance.json). Each has6 cases: allowed ticket, denied ticket, no ticket, spoofed username hint, live revoke and restore. Audit correlation uses exact authenticated users, resources, policy IDs/versions, results and distinct event IDs after activation. The two same-user deny events corroborate denial; the client records distinguish ordinary denial from username spoofing.
- [Protocol rejection](UNAUTHENTICATED-ENDPOINTS-acceptance.json): anonymous WebHDFS401/Negotiate and rejected Hive PLAIN SASL, without sending a password.
- [Authenticated infrastructure](SECURE-INFRASTRUCTURE-acceptance.json): 3 live DataNodes and3 RUNNING NodeManagers.
- [Ordinary ticket-cache clients](NATIVE-CLIENTS-acceptance.json): hdfs reads the expected JSON marker and Beeline CSV2 returns7.
- [Final authoritative state](FINAL33-acceptance.json): cluster2,3 HEALTHY redhat8 hosts,20 STARTED+24 INSTALLED components, no stale configs or active requests; supervised recovery restored true. Post-refresh allow/deny repeated for both services.

Security transition clears NodeManager recovery stores; the empty stores were
bootstrapped once and [verified as yarn-owned](nodemanager33-recovery-stores-initialized.json),
then supervised mode was restored and all three restarted normally. This is a
recorded workflow recovery, not a permanent Hadoop source patch. The shared
test disk exceeded98% usage; its NodeManager test threshold is99.5%, with the
1024MB minimum-free check retained. Real capacity alerts are not hidden.

Other local setup corrections were repository overlay metadata replacement,
Ranger2.4's native1G initial heaps, a required UserSync SSL keystore password,
and native Bigtop JAR-layout/SQLState differences in the acceptance clients.
They are not mislabeled as new source defects.

## Screenshots

All five files are real captures of the running applications, not generated
historical failure screens. No passwords, ticket/key bytes or browser storage
are published. The Kerberos page still displays descriptor templates in some
read-only fields; actual realm and principal names are established by API and
ticket observations, not those labels.

![Three registered healthy hosts](screenshots/ambari33-hosts.png)
![Kerberos enabled](screenshots/ambari33-kerberos.png)
![Native alert view with real capacity alerts retained](screenshots/ambari33-alerts.png)
![Managed Ranger services](screenshots/ranger33-services.png)
![Owned HDFS allow/deny policy](screenshots/ranger33-hdfs-policies.png)

Private secrets, keytabs, caches, KDC databases and unrestricted traces are
excluded. This archive is review evidence, not a turnkey cluster installer.
