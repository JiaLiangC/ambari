#!/usr/bin/env python3
"""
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
"""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from resource_management.core.exceptions import Fail
from resource_management.core.environment import Environment
from resource_management.core.logger import Logger
from TestYarnBigtopWorkflows import (
  YARN_CONFIG,
  SCRIPTS,
  load_module,
  params_module,
)


class TestNodeManagerRecoveryBootstrap(unittest.TestCase):
  def setUp(self):
    Logger.initialize_logger()
    self.directory = tempfile.TemporaryDirectory()
    self.addCleanup(self.directory.cleanup)
    self.root = Path(self.directory.name)
    self.recovery = self.root / "recovery"
    self.marker = self.root / "bootstrap.json"
    self.params = params_module(
      nm_security_marker_dir="/var/lib/ambari-agent/data/yarn",
      yarn_nodemanager_recovery_dir=str(self.recovery),
      security_enabled=True,
      config={"configurations": {"yarn-site": {
        "yarn.nodemanager.recovery.enabled": "true",
        "yarn.nodemanager.recovery.supervised": "true",
      }}},
    )
    environment = Environment(str(SCRIPTS.parent), test_mode=True)
    environment.__enter__()
    environment.set_params(self.params)
    self.addCleanup(environment.__exit__, None, None, None)
    for context in (
      patch.dict(sys.modules, {"params": self.params}),
      patch.object(YARN_CONFIG, "_nm_recovery_bootstrap_marker", return_value=str(self.marker)),
      patch.object(
        YARN_CONFIG, "_trusted_nm_security_marker",
        side_effect=lambda path, label: Path(path).exists(),
      ),
    ):
      context.start()
      self.addCleanup(context.stop)

  def record_reset(self):
    self.marker.write_text(json.dumps({
      "version": 1,
      "recovery_dir": str(self.recovery),
      "security_enabled": self.params.security_enabled,
    }))

  def test_missing_store_without_known_reset_keeps_supervised_failure(self):
    self.assertEqual((), YARN_CONFIG.nodemanager_recovery_startup_options())

  def test_known_reset_bootstraps_for_both_security_directions(self):
    original = dict(self.params.config["configurations"]["yarn-site"])
    for secure in (True, False):
      with self.subTest(secure=secure):
        self.params.security_enabled = secure
        self.record_reset()
        self.assertEqual(
          ("-Dyarn.nodemanager.recovery.supervised=false",),
          YARN_CONFIG.nodemanager_recovery_startup_options(),
        )
        self.assertEqual(original, self.params.config["configurations"]["yarn-site"])

  def test_existing_empty_or_damaged_store_never_gets_bootstrap_override(self):
    self.record_reset()
    store = self.recovery / "yarn-nm-state"
    store.mkdir(parents=True)
    self.assertEqual((), YARN_CONFIG.nodemanager_recovery_startup_options())
    (store / "CURRENT").write_text("invalid database")
    self.assertEqual((), YARN_CONFIG.nodemanager_recovery_startup_options())

  def test_disabled_recovery_or_supervision_preserves_requested_options(self):
    self.record_reset()
    yarn_site = self.params.config["configurations"]["yarn-site"]
    for key in tuple(yarn_site):
      with self.subTest(key=key):
        yarn_site[key] = "false"
        self.assertEqual((), YARN_CONFIG.nodemanager_recovery_startup_options())
        yarn_site[key] = "true"

  def test_foreign_path_security_mode_and_schema_records_are_rejected(self):
    for change in (
      {"recovery_dir": str(self.root / "other")},
      {"security_enabled": False},
      {"security_enabled": 1},
      {"version": 2},
      {"extra": "foreign"},
    ):
      with self.subTest(change=change):
        self.record_reset()
        record = json.loads(self.marker.read_text())
        self.marker.write_text(json.dumps({**record, **change}))
        with self.assertRaises(Fail):
          YARN_CONFIG.nodemanager_recovery_startup_options()

  def test_malformed_records_are_not_treated_as_reset_authorization(self):
    for value in ("not-json", "null", "[]", "{}"):
      with self.subTest(value=value):
        self.marker.write_text(value)
        with self.assertRaises(Fail):
          YARN_CONFIG.nodemanager_recovery_startup_options()

  def test_symlinked_database_is_rejected(self):
    self.record_reset()
    self.recovery.mkdir()
    (self.recovery / "yarn-nm-state").symlink_to(self.root / "missing")
    with self.assertRaises(Fail):
      YARN_CONFIG.nodemanager_recovery_startup_options()

  def test_completion_retains_reset_record_until_database_initialization(self):
    self.record_reset()
    with patch.object(YARN_CONFIG, "File") as resource:
      YARN_CONFIG.complete_nodemanager_recovery_bootstrap()
    resource.assert_not_called()
    self.assertTrue(self.marker.exists())

  def test_completed_start_consumes_marker_and_next_start_is_supervised(self):
    self.record_reset()
    store = self.recovery / "yarn-nm-state"
    store.mkdir(parents=True)
    (store / "CURRENT").write_text("MANIFEST-000001\n")
    with patch.object(
      YARN_CONFIG, "File", side_effect=lambda path, **kwargs: Path(path).unlink()
    ):
      YARN_CONFIG.complete_nodemanager_recovery_bootstrap()
    self.assertFalse(self.marker.exists())
    self.assertEqual((), YARN_CONFIG.nodemanager_recovery_startup_options())

  def test_failed_launch_keeps_marker_for_retry(self):
    self.record_reset()
    module = load_module("recovery_nodemanager", SCRIPTS / "nodemanager.py", {
      "yarn": YARN_CONFIG,
      "service": params_module(service=lambda *args, **kwargs: None),
      "nodemanager_upgrade": params_module(),
      "yarn_process_utils": params_module(),
    })
    with patch.object(module.Nodemanager, "configure"), \
      patch.object(module, "service", side_effect=Fail("launch failed")), \
      patch.object(module, "complete_nodemanager_recovery_bootstrap") as complete:
      with self.assertRaises(Fail):
        module.Nodemanager().start(params_module(set_params=lambda params: None))
    complete.assert_not_called()
    self.assertTrue(self.marker.exists())
    self.assertEqual(
      ("-Dyarn.nodemanager.recovery.supervised=false",),
      YARN_CONFIG.nodemanager_recovery_startup_options(),
    )
