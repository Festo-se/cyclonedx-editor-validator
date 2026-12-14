# SPDX-License-Identifier: GPL-3.0-or-later

import json
import logging
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import cdxev.log as log
from cdxev.validator.customreports import (
    GitLabCQReporter,
    SarifReporter,
    WarningsNgReporter,
    _fingerprint,
)


# noinspection PyUnresolvedReferences
class WarningsNgTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        formatter = log.LogMessageFormatter()
        cls.logger = logging.getLogger(__name__)
        cls.tempdir = TemporaryDirectory()
        cls.expected_file = os.path.join(cls.tempdir.name, "bom.json")
        cls.expected_target = os.path.join(cls.tempdir.name, "issues.json")
        warnings_ng_handler = WarningsNgReporter(
            Path(cls.expected_file), Path(cls.expected_target)
        )
        warnings_ng_handler.setFormatter(formatter)
        cls.logger.addHandler(warnings_ng_handler)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def test_format_full(self) -> None:
        line_start = 10
        message = "message"
        description = "description"
        module_name = "module"
        msg_obj = log.LogMessage(message, description, module_name, line_start)
        self.logger.error(msg_obj)
        self.assertEqual(str(self.logger.handlers[0].file_path), self.expected_file)
        self.assertEqual(str(self.logger.handlers[0].target), self.expected_target)
        expected_buffer = {
            "origin": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(Path(self.expected_file), msg_obj),
            "type": "SBOM",
            "category": "QA",
            "severity": "ERROR",
            "fileName": "bom.json",
            "pathName": self.tempdir.name,
            "lineStart": line_start,
            "message": message,
            "description": description,
            "moduleName": module_name,
        }
        self.assertDictEqual(self.logger.handlers[0].buffer["issues"][-1], expected_buffer)

    def test_format_without_line(self) -> None:
        line_start = None
        message = "message"
        description = "description"
        module_name = "module"
        msg_obj = log.LogMessage(message, description, module_name, line_start)
        self.logger.error(msg_obj)
        self.assertEqual(str(self.logger.handlers[0].file_path), self.expected_file)
        self.assertEqual(str(self.logger.handlers[0].target), self.expected_target)
        expected_buffer = {
            "origin": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(Path(self.expected_file), msg_obj),
            "type": "SBOM",
            "category": "QA",
            "severity": "ERROR",
            "fileName": "bom.json",
            "pathName": self.tempdir.name,
            "message": message,
            "description": description,
            "moduleName": module_name,
            "lineStart": 1,
        }
        self.assertDictEqual(self.logger.handlers[0].buffer["issues"][-1], expected_buffer)

    def test_format_without_module(self) -> None:
        line_start = 10
        message = "message"
        description = "description"
        module_name = None
        msg_obj = log.LogMessage(message, description, module_name, line_start)
        self.logger.error(msg_obj)
        self.assertEqual(str(self.logger.handlers[0].file_path), self.expected_file)
        self.assertEqual(str(self.logger.handlers[0].target), self.expected_target)
        expected_buffer = {
            "origin": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(Path(self.expected_file), msg_obj),
            "type": "SBOM",
            "category": "QA",
            "severity": "ERROR",
            "fileName": "bom.json",
            "pathName": self.tempdir.name,
            "lineStart": line_start,
            "message": message,
            "description": description,
            "moduleName": "",
        }
        self.assertDictEqual(self.logger.handlers[0].buffer["issues"][-1], expected_buffer)

    def test_wrong_format(self) -> None:
        with self.assertRaises(TypeError) as exc:
            self.logger.error("only string message")
        self.assertEqual("JenkinsFormatter cannot process string messages", exc.exception.args[0])

    def test_close(self) -> None:
        line_start = 10
        message = "message"
        description = "description"
        module_name = None
        msg_obj = log.LogMessage(message, description, module_name, line_start)
        self.logger.error(msg_obj)
        with mock.patch("pathlib.Path.write_text", mock.mock_open()) as write_text_mocked:
            self.logger.handlers[0].close()
        self.assertIn('"origin": "CycloneDX Editor Validator"', write_text_mocked.call_args[0][0])

    def test_file_path_missing(self) -> None:
        self.logger.handlers[0].file_path = None
        line_start = 10
        message = "message"
        description = "description"
        module_name = None
        msg_obj = log.LogMessage(message, description, module_name, line_start)
        self.logger.error(msg_obj)
        self.assertIsNone(self.logger.handlers[0].file_path)
        self.assertEqual(str(self.logger.handlers[0].target), self.expected_target)
        expected_buffer = {
            "origin": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(None, msg_obj),
            "type": "SBOM",
            "category": "QA",
            "severity": "ERROR",
            "lineStart": line_start,
            "message": message,
            "description": description,
            "moduleName": "",
        }
        self.assertDictEqual(self.logger.handlers[0].buffer["issues"][-1], expected_buffer)
        self.logger.handlers[0].file_path = Path(self.expected_file)


class TestGitLabCQReporter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.file_path = Path("test.log")
        cls.target = mock.MagicMock()
        cls.reporter = GitLabCQReporter(cls.file_path, cls.target)

    def test_emit(self):
        record = mock.MagicMock()
        record.exc_info = None
        record.msg = log.LogMessage("Test Message", "test", "module", 10)
        self.reporter.buffer = []
        self.reporter.emit(record)
        self.assertEqual(len(self.reporter.buffer), 1)
        self.assertEqual(self.reporter.buffer[0]["description"], "test")
        self.assertEqual(self.reporter.buffer[0]["location"]["path"], "test.log")
        self.assertEqual(self.reporter.buffer[0]["location"]["lines"]["begin"], 10)

    def test_findings_have_distinct_stable_fingerprints(self):
        first = log.LogMessage("Invalid SBOM", "First problem", "component", 10)
        second = log.LogMessage("Invalid SBOM", "Second problem", "component", 10)

        assert _fingerprint(self.file_path, first) == _fingerprint(self.file_path, first)
        assert _fingerprint(self.file_path, first) == _fingerprint(
            Path("another-workspace") / self.file_path.name,
            first,
        )
        assert _fingerprint(self.file_path, first) != _fingerprint(self.file_path, second)

    def test_type_error(self):
        record = mock.MagicMock()
        record.exc_info = None
        record.msg = "String message"

        with self.assertRaises(TypeError) as exc:
            self.reporter.emit(record)
        self.assertEqual("GitLabFormatter cannot process string messages", exc.exception.args[0])

    def test_emit_with_frame(self):
        handler = GitLabCQReporter(None, self.target)
        record = mock.MagicMock()
        record.msg = log.LogMessage("Test Message", "test", "module", 10)
        record.exc_info = (None, None, mock.MagicMock())

        with mock.patch("traceback.extract_tb") as mock_extract_tb:
            mock_extract_tb.return_value = [mock.MagicMock(filename="test.py", lineno=30)]
            handler.emit(record)

        self.assertEqual(len(handler.buffer), 1)
        self.assertEqual(handler.buffer[0]["location"]["lines"]["begin"], 30)
        self.assertEqual(handler.buffer[0]["location"]["path"], "test.py")

    def test_close(self):
        self.reporter.buffer = [{"issue": "1"}, {"issue": "2"}]
        self.reporter.close()
        self.assertEqual(self.target.write.call_count, 1)
        expected_output = (
            '[\n    {\n        "issue": "1"\n    }' + ',\n    {\n        "issue": "2"\n    }\n]'
        )
        self.assertEqual(self.target.write.call_args[0][0], expected_output)


class TestSarifReporter(unittest.TestCase):
    @staticmethod
    def _record(
        msg: log.LogMessage | str,
        exc_info: tuple[None, None, mock.MagicMock] | None = None,
        levelno: int = logging.ERROR,
    ) -> mock.MagicMock:
        record = mock.MagicMock()
        record.msg = msg
        record.exc_info = exc_info
        record.levelno = levelno
        return record

    def test_emit(self):
        reporter = SarifReporter(Path("sboms") / "bom.json", mock.MagicMock())
        msg = log.LogMessage("Invalid SBOM", "Missing name", "pkg:foo", 10)
        reporter.emit(self._record(msg))

        self.assertEqual(
            reporter.results,
            [
                {
                    "ruleId": "invalid-sbom",
                    "level": "error",
                    "message": {"text": "Missing name"},
                    "partialFingerprints": {
                        SarifReporter.FINGERPRINT_KEY: _fingerprint(
                            Path("sboms") / "bom.json", msg
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "sboms/bom.json"},
                                "region": {"startLine": 10},
                            },
                            "logicalLocations": [{"name": "pkg:foo"}],
                        }
                    ],
                }
            ],
        )

    def test_rules_are_deduplicated(self):
        reporter = SarifReporter(Path("bom.json"), mock.MagicMock())
        reporter.emit(self._record(log.LogMessage("Invalid SBOM", "first")))
        reporter.emit(self._record(log.LogMessage("Invalid SBOM", "second")))

        rules = reporter.to_sarif()["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules], ["invalid-sbom"])
        self.assertEqual(len(reporter.results), 2)

    def test_absolute_path_becomes_file_uri(self):
        path = Path(__file__).resolve()
        reporter = SarifReporter(path, mock.MagicMock())
        reporter.emit(self._record(log.LogMessage("Invalid SBOM", "x")))

        uri = reporter.results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, path.as_uri())

    def test_emit_with_frame(self):
        reporter = SarifReporter(None, mock.MagicMock())
        record = self._record(
            log.LogMessage("Invalid SBOM", "x"), exc_info=(None, None, mock.MagicMock())
        )
        with mock.patch("traceback.extract_tb") as mock_extract_tb:
            mock_extract_tb.return_value = [mock.MagicMock(filename="test.py", lineno=30)]
            reporter.emit(record)

        physical = reporter.results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "test.py")
        self.assertEqual(physical["region"]["startLine"], 30)

    def test_no_location(self):
        reporter = SarifReporter(None, mock.MagicMock())
        reporter.emit(self._record(log.LogMessage("Invalid SBOM", "x")))
        self.assertNotIn("locations", reporter.results[0])

    def test_type_error(self):
        reporter = SarifReporter(Path("bom.json"), mock.MagicMock())
        with self.assertRaises(TypeError) as exc:
            reporter.emit(self._record("String message"))
        self.assertEqual("SarifFormatter cannot process string messages", exc.exception.args[0])

    def test_close_writes_empty_run(self):
        target = mock.MagicMock()
        SarifReporter(Path("bom.json"), target).close()

        sarif = json.loads(target.write.call_args[0][0])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])
