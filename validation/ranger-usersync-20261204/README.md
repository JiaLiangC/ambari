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

# Ranger 2.4 UserSync readiness investigation

Plugin activation was submitted after UserSync startup had already failed.
This was a local orchestration mistake. It also exposed an older Ranger bug:
creating default policies with a missing Ambari service-check user dereferences
a null user result and returns HTTP400. Calling it only a slow synchronization
or a missing HDFS/Hive-user validation error would be inaccurate.

## Exact historical lineage

[Request/task fields](historical-lineage.json) establish the ordering:

| Request | Result | Relevant behavior |
| --- | --- | --- |
| 16 | FAILED | Ranger Admin started, UserSync failed |
| 17 | FAILED | UserSync startup still failed |
| 18 | ABORTED | Plugin activation started after request17 ended; repository creation repeatedly returned400 |
| 19 | COMPLETED | UserSync successfully started after its local heap override was corrected |
| 20 | COMPLETED | Both authorizer restart tasks succeeded |

The native2.4 initial heap is1G. The local UserSync maximum had incorrectly
been set to256m. Retaining the native-compatible1G maximum allowed startup.
The Ambari stack default is already1g; the low maximum was a local test override.

## Controlled reproduction

The isolated probe used a new disposable service and Unix user, without changing
the existing HDFS/Hive repositories or policies:

1. Verify the probe user is absent from Ranger.
2. Copy the configuration of the working HDFS repository, changing its name and setting `configs["ambari.service.check.user"]` to that absent user.
3. Submit creation: [HTTP400/statusCode1](repository-before-sync.json).
4. Create that Unix account on the configured UserSync host and poll exact native user records.
5. After51.9seconds, Ranger reports that exact user with `owner=rangerusersync`, `syncSource=Unix`, `userSource=1`, and active status1.
6. Submit the same service payload: HTTP200 with the expected service name/ID.
7. Delete the disposable service, local user, Ranger user, and generated tag service.

[Full controlled observations](readiness-acceptance.json) retain the initially
empty user query and subsequent native Unix synchronization record.
[Cleanup](probe-cleanup.json) records successful removal of the local user and
HTTP204 removal of the Ranger user; the generated tag service was separately
removed and the test HDFS service was confirmed absent.

An initial probe changing only plugin download/user configuration returned200;
that was not the trigger. The reproducing property is the Ambari service-check
user. The preliminary disposable objects were also removed.

## Source cause and existing upstream correction

[Native original stack](native-stack.json) identifies
`ServiceDBStore.populateDefaultPolicies(ServiceDBStore.java:3364)`.
In [Ranger2.4 source](https://github.com/apache/ranger/blob/release-ranger-2.4.0/security-admin/src/main/java/org/apache/ranger/biz/ServiceDBStore.java#L3364),
the code logs `vXUser.getName()` immediately after `createServiceConfigUser()`.
[That helper](https://github.com/apache/ranger/blob/release-ranger-2.4.0/security-admin/src/main/java/org/apache/ranger/biz/XUserMgr.java#L2520)
schedules external-user creation after transaction commit and may return null
before the commit. Dereferencing it fails and rolls back service creation.

[Ranger2.6 already uses the username directly](https://github.com/apache/ranger/blob/release-ranger-2.6.0/security-admin/src/main/java/org/apache/ranger/biz/ServiceDBStore.java#L3477),
without dereferencing that nullable return. Current master does the same. This
investigation does not submit a duplicate current-source PR or claim Ranger2.6
binary validation. The uploaded RPMs actually contain Ranger2.4, while the
BIGTOP3.3.0 stack advertises2.6.

## Local prevention

The local deployment harness now checks exact component states before changing
plugin configuration: both Ranger Admin and UserSync must be STARTED. It then
checks exact active Ranger users for the configured service-check user, hdfs and
hive, waiting at most120seconds if synchronization is still pending. It fails
immediately for a stopped/failed component or unsuccessful native API lookup.

[Positive readiness](native-plugin-readiness.json) passed on the running cluster.
[Negative validation](plugin-readiness-negative-validation.json) confirmed that
a stopped UserSync is rejected before any Ranger HTTP call; this used injected
structured observations and did not modify the live cluster.

This guard is local deployment tooling, not an Ambari source patch. It protects
the reused2.4 RPM workflow without rebuilding RPMs or weakening authorization.
