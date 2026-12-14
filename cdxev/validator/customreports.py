# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import logging
import pathlib
import re
import traceback
import typing as t
from typing import Tuple

from cdxev.log import LogMessage
from cdxev.pkg import VERSION


def _fingerprint(file_path: pathlib.Path | None, message: LogMessage) -> str:
    identity = "\0".join(
        (
            file_path.name if file_path is not None else "",
            message.message,
            message.description,
            message.module_name or "",
            str(message.line_start or ""),
        )
    )
    return hashlib.sha256(identity.encode()).hexdigest()


class WarningsNgReporter(logging.Handler):
    """
    Reporter which writes in a JSON format for Jenkins's static analysis model. See
    https://github.com/jenkinsci/analysis-model/blob/master/src/main/java/edu/hm/hafner/analysis/Issue.java
    """

    # noinspection PyDefaultArgument
    def __init__(
        self,
        file_path: pathlib.Path,
        target: t.Union[t.TextIO, pathlib.Path],
        buffer: t.Optional[dict[str, list]] = None,
    ) -> None:
        """
        Creates a new handler with the given target.

        :param target: The target can be either a path to a file or a text stream object.
        """
        super().__init__(logging.ERROR)
        self.buffer = buffer if buffer is not None else {"issues": []}
        self.target = target
        self.file_path = file_path

    def emit(self, record: logging.LogRecord) -> None:
        issue = self.format_record(record)
        self.buffer["issues"].append(issue)

    def format_record(self, record: logging.LogRecord) -> dict[str, t.Union[str, int]]:
        if not isinstance(record.msg, LogMessage):
            raise TypeError("JenkinsFormatter cannot process string messages")

        frame = None
        if record.exc_info is not None:
            tb = traceback.extract_tb(
                record.exc_info[2] if isinstance(record.exc_info, Tuple) else None
            )
            frame = tb.pop()

        if self.file_path is not None:
            file_name = self.file_path.name
            path_name = str(self.file_path.parent)
            line_start = record.msg.line_start
        elif frame is not None:
            file_path = pathlib.Path(frame.filename)
            file_name = file_path.name
            path_name = str(file_path.parent)
            line_start = frame.lineno
        else:
            file_name = None
            path_name = None
            line_start = record.msg.line_start

        if record.msg.module_name:
            module_name = record.msg.module_name
        else:
            module_name = ""

        issue: dict[str, t.Union[str, int]] = {
            "origin": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(self.file_path, record.msg),
            "type": "SBOM",
            "category": "QA",
            "message": record.msg.message,
            "description": record.msg.description,
            "moduleName": module_name,
            "severity": record.levelname,
            "lineStart": line_start if line_start is not None else 1,
        }

        if file_name is not None:
            issue["fileName"] = file_name

        if path_name is not None:
            issue["pathName"] = path_name

        return issue

    def close(self) -> None:
        """
        Close the handler and write the buffer to the target.
        """
        s = json.dumps(self.buffer, indent=4)
        try:
            if isinstance(self.target, pathlib.Path):
                self.target.write_text(s, encoding="utf_8")
            else:
                self.target.write(s)
        finally:
            super().close()


class GitLabCQReporter(logging.Handler):
    """
    Reporter which writes in a JSON format for GitLab Code Quality Report.
    See https://docs.gitlab.com/ee/ci/testing/code_quality.html#implement-a-custom-tool
    """

    # noinspection PyDefaultArgument
    def __init__(
        self,
        file_path: pathlib.Path,
        target: t.Union[t.TextIO, pathlib.Path],
        buffer: t.Optional[list] = None,
    ) -> None:
        """
        Creates a new handler with the given target.

        :param target: The target can be either a path to a file or a text stream object.
        """
        super().__init__(logging.ERROR)

        self.buffer = buffer if buffer is not None else []
        self.target = target
        self.file_path = file_path

    def emit(self, record: logging.LogRecord) -> None:
        issue = self.format_record(record)
        self.buffer.append(issue)

    def format_record(self, record: logging.LogRecord) -> dict[str, t.Union[str, int, dict]]:
        if not isinstance(record.msg, LogMessage):
            raise TypeError("GitLabFormatter cannot process string messages")

        frame = None
        if record.exc_info is not None:
            tb = traceback.extract_tb(
                record.exc_info[2] if isinstance(record.exc_info, Tuple) else None
            )
            frame = tb.pop()

        if self.file_path is not None:
            file_name = self.file_path.name
            line_start = record.msg.line_start
        elif frame is not None:
            file_path = pathlib.Path(frame.filename)
            file_name = file_path.name
            line_start = frame.lineno
        else:
            file_name = None
            line_start = record.msg.line_start

        issue: dict[str, t.Union[str, int, dict]] = {
            "description": record.msg.description,
            "check_name": "CycloneDX Editor Validator",
            "fingerprint": _fingerprint(self.file_path, record.msg),
            "severity": "blocker",
            "location": {
                "path": file_name,
                "lines": {
                    "begin": line_start if line_start is not None else 1,
                },
            },
        }

        return issue

    def close(self) -> None:
        """
        Close the handler and write the buffer to the target.
        """
        s = json.dumps(self.buffer, indent=4)
        try:
            if isinstance(self.target, pathlib.Path):
                self.target.write_text(s, encoding="utf_8")
            else:
                self.target.write(s)
        finally:
            super().close()


class SarifReporter(logging.Handler):
    """
    Reporter which writes a SARIF 2.1.0 log (Static Analysis Results Interchange Format).
    See https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
    """

    SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
    TOOL_NAME = "CycloneDX Editor Validator"
    INFORMATION_URI = "https://github.com/Festo-se/cyclonedx-editor-validator"
    FINGERPRINT_KEY = "cdxevFingerprint/v1"

    def __init__(
        self,
        file_path: pathlib.Path,
        target: t.Union[t.TextIO, pathlib.Path],
    ) -> None:
        """
        Creates a new handler with the given target.

        :param file_path: The path of the validated SBOM, used as the result location.
        :param target: The target can be either a path to a file or a text stream object.
        """
        super().__init__(logging.ERROR)
        self.target = target
        self.file_path = file_path
        self.rules: dict[str, dict[str, t.Any]] = {}
        self.results: list[dict[str, t.Any]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.results.append(self.format_record(record))

    @staticmethod
    def _rule_id(message: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", message.lower()).strip("-") or "sbom-issue"

    @staticmethod
    def _level(record: logging.LogRecord) -> str:
        if record.levelno >= logging.ERROR:
            return "error"
        if record.levelno >= logging.WARNING:
            return "warning"
        return "note"

    @staticmethod
    def _artifact_uri(path: pathlib.Path) -> str:
        return path.as_uri() if path.is_absolute() else path.as_posix()

    def format_record(self, record: logging.LogRecord) -> dict[str, t.Any]:
        if not isinstance(record.msg, LogMessage):
            raise TypeError("SarifFormatter cannot process string messages")

        frame = None
        if record.exc_info is not None:
            tb = traceback.extract_tb(
                record.exc_info[2] if isinstance(record.exc_info, Tuple) else None
            )
            frame = tb.pop()

        artifact_path: t.Optional[pathlib.Path]
        if self.file_path is not None:
            artifact_path = self.file_path
            line_start = record.msg.line_start
        elif frame is not None:
            artifact_path = pathlib.Path(frame.filename)
            line_start = frame.lineno
        else:
            artifact_path = None
            line_start = record.msg.line_start

        rule_id = self._rule_id(record.msg.message)
        if rule_id not in self.rules:
            self.rules[rule_id] = {
                "id": rule_id,
                "name": record.msg.message,
                "shortDescription": {"text": record.msg.message},
            }

        location: dict[str, t.Any] = {}
        if artifact_path is not None:
            location["physicalLocation"] = {
                "artifactLocation": {"uri": self._artifact_uri(artifact_path)},
                "region": {"startLine": line_start if line_start is not None else 1},
            }
        if record.msg.module_name:
            location["logicalLocations"] = [{"name": record.msg.module_name}]

        result: dict[str, t.Any] = {
            "ruleId": rule_id,
            "level": self._level(record),
            "message": {"text": record.msg.description or record.msg.message},
            "partialFingerprints": {
                self.FINGERPRINT_KEY: _fingerprint(self.file_path, record.msg),
            },
        }
        if location:
            result["locations"] = [location]

        return result

    def to_sarif(self) -> dict[str, t.Any]:
        return {
            "$schema": self.SCHEMA_URI,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.TOOL_NAME,
                            "version": VERSION,
                            "informationUri": self.INFORMATION_URI,
                            "rules": list(self.rules.values()),
                        }
                    },
                    "results": self.results,
                }
            ],
        }

    def close(self) -> None:
        """
        Close the handler and write the SARIF log to the target.
        """
        s = json.dumps(self.to_sarif(), indent=4)
        try:
            if isinstance(self.target, pathlib.Path):
                self.target.write_text(s, encoding="utf_8")
            else:
                self.target.write(s)
        finally:
            super().close()
