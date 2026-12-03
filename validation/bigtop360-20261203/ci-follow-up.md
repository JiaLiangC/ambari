<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements. See the NOTICE file
distributed with this work for additional information
regarding copyright ownership. The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License. You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied. See the License for the
specific language governing permissions and limitations
under the License.
-->

# CI failures and fixes

## Unrecognized license headers

PRs [4278](https://github.com/apache/ambari/pull/4278) and
[4280](https://github.com/apache/ambari/pull/4280) initially failed the RAT gate:

```text
[ERROR] Unexpected count for UNAPPROVED, limit is [0,0]. Count: 2
Counter(s) UNAPPROVED exceeded minimum or maximum values.
```

Four new regression tests had abbreviated ASF license headers. Replacing them
with the standard complete header fixes recognition without excluding files
or disabling checks.

| PR | Public failing log | Fix commit |
| --- | --- | --- |
| 4278 | [Build 1 console](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4278/1/console) | [d61f1f5506](https://github.com/JiaLiangC/ambari/commit/d61f1f550683f401e013782b77c13733766769e4) |
| 4280 | [Build 1 console](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4280/1/console) | [1588ecf286](https://github.com/JiaLiangC/ambari/commit/1588ecf28638d6bca4412e12a93c84eeb131cdca) |

Both complete local 17-module RAT checks passed:

```sh
mvn -B org.apache.rat:apache-rat-plugin:0.18:check -Dmaven.artifact.threads=10
```

Both PRs' second Jenkins builds also passed the RAT stage.

## Concurrent Python runners share and delete the same directory

After RAT passed, [PR 4280 build 2](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4280/2/console)
failed its server Python tests with 104 errors. Representative failure:

```text
ERROR: test_parse_properties_file (TestAmbariServer.TestAmbariServer)
  File "/usr/lib/python3.10/tempfile.py", line 395, in _mkstemp_inner
    fd = _os.open(file, flags, 0o600)
FileNotFoundError: [Errno 2] No such file or directory: '/tmp/ambari-test/tmpruj5xaem'
...
Ran 1313 tests in 15.712s
FAILED (errors=104, skipped=1)
```

The test entry point previously selected the same directory for every run:

```python
newtmpdirpath = os.path.join(oldtmpdirpath, "ambari-test")
tempfile.tempdir = newtmpdirpath
# at completion
shutil.rmtree(newtmpdirpath)
```

Independent jobs on one Jenkins agent can consequently remove each other's
temporary files. The public pipeline stage metadata shows overlapping runs:

| Build | Server Python stage start (UTC) | Duration |
| --- | --- | --- |
| [4278 / 2](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4278/2/wfapi/describe) | 2026-12-03 07:32:58.572 | 74.883 seconds |
| [4280 / 2](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4280/2/wfapi/describe) | 2026-12-03 07:33:11.037 | 76.587 seconds |

The first job finished approximately 12.5 seconds before the second job.
The second job's failures consistently reference the removed shared parent.

The [follow-up commit in PR 4280](https://github.com/JiaLiangC/ambari/commit/06d0db9e9c5cfa36f49025cc9d859716fd7db0c2)
creates a unique `TemporaryDirectory` for each
invocation, restores the previous `tempfile.tempdir` in `finally`, and cleans up
only its own directory. Importing the runner no longer selects a shared path.

The regression test launches two real Python processes using one parent
directory. One remains active while the other exits; the remaining process must
still be able to create a file. It also checks distinct paths and cleanup of
each process's own directory. Another test verifies cleanup and restoration
when test discovery raises an exception.

Run the focused regression through the real test entry point:

```sh
cd ambari-server/src/test/python
PYTHONPATH=../../../../ambari-common/src/main/python \
  python3 unitTests.py false TestBigtopStackTestInfrastructure.py
```

Result: 8 tests, zero errors and zero failures. Ruff, `git diff --check`, and
the complete Maven RAT reactor also passed after this change.

An initial local full-suite attempt used Python 3.12 without the Maven-bundled
dependencies and the required working directory. It failed on missing modules
(`javaproperties`, `imp`) and relative fixture paths; it is not counted as a
successful full-suite validation. Jenkins uses its prepared Python environment
and remains the source of the complete pipeline result.

Jenkins [PR 4280 build 3](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4280/3/console)
then passed the complete Server Python stage: **1497 tests, zero errors and
zero failures**, using an isolated `/tmp/ambari-test-*` root. The overlapping
4278/4280 builds ran on agent `hadoop53`.

## Corrupt shared Maven cache on the frontend agent

[PR 4279 build 1](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4279/1/console)
passed the Python and Java stages, but its Ambari React UI branch failed on
agent `hadoop6` while initializing frontend-maven-plugin 1.11.0:

```text
Non-readable POM /home/jenkins/.m2/repository/com/fasterxml/jackson/jackson-parent/2.9.1.2/jackson-parent-2.9.1.2.pom:
input contained no data
...
A required class was missing while executing
com.github.eirslett:frontend-maven-plugin:1.11.0:install-node-and-npm:
com/fasterxml/jackson/annotation/JsonView
```

The invalid-parent warning appears repeatedly in the same job, including
earlier successful Maven stages. This is evidence of a persistent empty
cached POM rather than a Ranger plugin regression. Missing parent metadata
prevents Maven from resolving the complete frontend plugin classpath.

An empty commit requested a retry; Jenkins' public rebuild endpoint requires
authentication even with a valid anonymous crumb. The retry was assigned to
the same agent. Rather than modifying an administrator-owned cache, commit
[fc069b7b25](https://github.com/JiaLiangC/ambari/commit/fc069b7b25af946e3348937e1480da9486a1f57c)
sets `FRONTEND_MAVEN_REPO` to the current workspace's
`target/frontend-maven-repository` and passes it to all six frontend installer
invocations. The frontend steps reuse that cache within the job. The Java
build continues to use the normal shared Maven repository.

Validated locally with the actual failing goal, first against a fresh isolated
repository and then with Node/npm already installed:

```sh
mvn -B -Dmaven.repo.local=/path/to/job/frontend-maven-repository \
  -pl ambari-web \
  com.github.eirslett:frontend-maven-plugin:1.11.0:install-node-and-npm@install-node-and-npm-react
```

Both invocations returned `BUILD SUCCESS`; the second reused Node v22.23.1
and npm 10.9.8. All six Jenkins installer commands passed shell syntax checks,
and the complete 17-module RAT reactor passed. The job-local cache adds one
fresh frontend-tool dependency download per clean workspace; it does not
replace the Java dependency cache or skip any tests.

## Deterministic host-deletion test fixture

[PR 4279 build 3](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4279/3/console)
passed Python tests, then reported one error among 5896 Java tests:

```text
ClusterImplTest.testDeleteHost
JdbcSQLIntegrityConstraintViolationException:
FK_HOST_VERSION_HOST_ID: AMBARI.HOST_VERSION FOREIGN KEY(HOST_ID)
REFERENCES AMBARI.HOSTS(HOST_ID)
DELETE FROM hosts WHERE (host_id = ?) [23503-250]
```

The fixture maps a host and immediately deletes it while its default
AmbariEventPublisher processes host-version events asynchronously. Existing
peer lifecycle/listener tests synchronize that publisher with
`EventBusSynchronizer`. Commit
[8987769b7a](https://github.com/JiaLiangC/ambari/commit/8987769b7ac58a865f76aff20065889afa8b65f9)
uses the same test utility. It also creates a repository version explicitly,
asserts that the host-version child rows exist before deletion, and asserts
their removal afterwards. All existing host-deletion assertions remain.
Production Java code and event behavior are unchanged; this is a deterministic
test fixture, not a claim to fix concurrent production host deletion.

```sh
mvn -B -am test -pl ambari-server -Dtest=ClusterImplTest \
  -Dsurefire.failIfNoSpecifiedTests=false -DskipPythonTests \
  -DskipAdminWebTests=true -DskipUiBuild=true -Drat.skip
```

Result: `BUILD SUCCESS`, including checkstyle. Surefire XML confirms 8 lifecycle
tests and 3 same-named view tests passed, with zero errors/failures. Build 4
was triggered for the new PR head.

## Observed full CI successes

- [PR 4278 build 2](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4278/2/): **SUCCESS**, head `d61f1f550683f401e013782b77c13733766769e4`.
- [PR 4280 build 3](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4280/3/): **SUCCESS**, head `06d0db9e9c5cfa36f49025cc9d859716fd7db0c2`.
- [PR 4279 build 4](https://ci-hadoop.apache.org/job/Ambari/job/Ambari-PreCommit-GitHub-PR/job/PR-4279/4/): **SUCCESS**, head `8987769b7ac58a865f76aff20065889afa8b65f9`.

Authenticated GitHub status queries independently confirmed
`continuous-integration/jenkins/pr-merge=success` on all three exact heads.

## Status boundary

This report records diagnosed failures and focused verification. A passing RAT
stage or local regression is not a claim that the entire Jenkins pipeline has
passed. Consult the PR's current-head Jenkins status for the final outcome.
