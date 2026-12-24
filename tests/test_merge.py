# SPDX-License-Identifier: GPL-3.0-or-later

import copy
import json
import unittest
from collections import Counter
from itertools import chain, combinations, product
from pathlib import Path
from unittest.mock import patch

from cdxev import merge
from cdxev.auxiliary.identity import ComponentIdentity, VulnerabilityIdentity
from cdxev.auxiliary.sbom_functions import (
    add_merged_metadata_component_to_dependencies,
    extract_components,
)
from cdxev.validator.validate import validate_sbom
from tests.auxiliary import helper as helper

path_to_folder_with_test_sboms = "tests/auxiliary/test_merge_sboms/"


def _build_component(
    name: str,
    bom_ref: str = "",
    *,
    version: str = "1.0.0",
    children: list[dict] | None = None,
) -> dict:
    component = {
        "type": "library",
        "name": name,
        "version": version,
    }
    if bom_ref:
        component["bom-ref"] = bom_ref
    if children is not None:
        component["components"] = children
    return component


def _build_sbom(
    components: list[dict],
    *,
    metadata_component: dict | None = None,
    dependencies: list[dict] | None = None,
    compositions: list[dict] | None = None,
    vulnerabilities: list[dict] | None = None,
) -> dict:
    sbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": components,
    }
    if metadata_component is not None:
        sbom["metadata"] = {"component": metadata_component}
    if dependencies is not None:
        sbom["dependencies"] = dependencies
    if compositions is not None:
        sbom["compositions"] = compositions
    if vulnerabilities is not None:
        sbom["vulnerabilities"] = vulnerabilities
    return sbom


def _collect_all_refs(sbom: dict) -> list[str]:
    def _recurse(d: object) -> list[str]:
        result = []
        match d:
            case dict():
                for k, v in d.items():
                    if k == "bom-ref":
                        result.append(v)
                    else:
                        result.extend(_recurse(v))
            case list():
                for v in d:
                    result.extend(_recurse(v))
        return result

    return _recurse(sbom)


def _collect_component_refs(sbom: dict) -> set[str]:
    refs = {
        component["bom-ref"]
        for component in extract_components(sbom.get("components", []))
        if component.get("bom-ref", "")
    }
    metadata_component = sbom.get("metadata", {}).get("component", {})
    metadata_ref = metadata_component.get("bom-ref", "")
    if metadata_ref:
        refs.add(metadata_ref)
    return refs


def _assert_no_dangling_refs(sbom: dict) -> None:
    refs = _collect_component_refs(sbom)

    for dependency in sbom.get("dependencies", []):
        if dependency.get("ref", "") not in refs:
            raise AssertionError(f"Dangling dependency ref: {dependency}")
        for dependency_ref in dependency.get("dependsOn", []):
            if dependency_ref not in refs:
                raise AssertionError(f"Dangling dependsOn ref: {dependency_ref}")

    for composition in sbom.get("compositions", []):
        for assembly_ref in composition.get("assemblies", []):
            if assembly_ref not in refs:
                raise AssertionError(f"Dangling composition ref: {assembly_ref}")

    for vulnerability in sbom.get("vulnerabilities", []):
        for affected in vulnerability.get("affects", []):
            affected_ref = affected.get("ref", "")
            if affected_ref not in refs:
                raise AssertionError(f"Dangling vulnerability ref: {affected_ref}")


def _find_component(sbom: dict, bom_ref: str) -> dict:
    for component in extract_components(sbom.get("components", [])):
        if component.get("bom-ref", "") == bom_ref:
            return component
    raise AssertionError(f"Component {bom_ref} not found")


class TestCompareSboms(unittest.TestCase):
    def test_equal(self) -> None:
        sbom1 = helper.load_governing_program()
        self.assertTrue(helper.compare_sboms(sbom1, sbom1))

    def test_unequal(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_sub_program()
        self.assertFalse(helper.compare_sboms(sbom1, sbom2))


class TestMergeSboms(unittest.TestCase):
    def _load_reference_sbom(self, spec_version: str) -> dict:
        with open(
            "tests/auxiliary/test_validate_sboms/"
            "Acme_Application_9.1.1_ec7781220ec7781220ec778122012345_20220217T101458.cdx.json",
            "r",
            encoding="utf_8_sig",
        ) as f:
            sbom = json.load(f)
        sbom["specVersion"] = spec_version
        return sbom

    def test_no_vulnerabilities(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_sub_program()
        sbom_merged = helper.load_governing_program_merged_sub_program()
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom2]), sbom_merged))

    def test_merge_uses_highest_spec_version(self) -> None:
        for versions in (["1.3", "1.7"], ["1.7", "1.3"]):
            sboms = [_build_sbom([]), _build_sbom([])]
            for sbom, version in zip(sboms, versions, strict=True):
                sbom["specVersion"] = version

            self.assertEqual(merge.merge(sboms)["specVersion"], "1.7")

    def test_merge_sbom_with_itself_vulnerabilities(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_governing_program()
        sbom_merged = helper.load_governing_program()
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom2]), sbom_merged))

    def test_merge_sbom_with_duplicate_component(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_sub_program()
        sbom2["components"].append(sbom2["components"][0])
        sbom2["components"].append(sbom2["components"][1])
        sbom_merged = helper.load_governing_program_merged_sub_program()
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom2]), sbom_merged))

    def test_vulnerabilities_in_the_second(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_sub_program()
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]

        sbom2["vulnerabilities"] = original_vulnerabilities
        sbom_merged = helper.load_governing_program_merged_sub_program()
        sbom_merged["vulnerabilities"] = original_vulnerabilities
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom2]), sbom_merged))

    def test_vulnerabilities_in_the_first(self) -> None:
        sbom1 = helper.load_governing_program()
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]

        sbom1["vulnerabilities"] = original_vulnerabilities
        sbom2 = helper.load_sub_program()
        sbom_merged = helper.load_governing_program_merged_sub_program()
        sbom_merged["vulnerabilities"] = original_vulnerabilities
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom2]), sbom_merged))

    def test_merge_sboms_same_sbom(self) -> None:
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]
        new_vulnerabilities = vulnerabilities["new_vulnerabilities"]
        merged_vulnerabilities = vulnerabilities["merged_vulnerabilities"]

        sbom1 = helper.load_governing_program()
        sbom1["vulnerabilities"] = new_vulnerabilities
        sbom2 = helper.load_sub_program()
        sbom2["vulnerabilities"] = original_vulnerabilities
        sbom_merged = helper.load_governing_program_merged_sub_program()
        sbom_merged["vulnerabilities"] = merged_vulnerabilities
        sbom3 = helper.load_governing_program()
        sbom3["vulnerabilities"] = original_vulnerabilities
        sbom4 = helper.load_sub_program()
        sbom4["components"][2]["version"] = "2.24.0"
        self.assertTrue(helper.compare_sboms(merge.merge([sbom1, sbom1]), sbom1))
        self.assertTrue(helper.compare_sboms(merge.merge([sbom2, sbom2]), sbom2))
        self.assertTrue(helper.compare_sboms(merge.merge([sbom3, sbom3]), sbom3))
        self.assertTrue(helper.compare_sboms(merge.merge([sbom4, sbom4]), sbom4))
        self.assertTrue(helper.compare_sboms(merge.merge([sbom_merged, sbom_merged]), sbom_merged))

    def test_no_composition_in_sboms(self) -> None:
        sbom1 = helper.load_governing_program()
        sbom2 = helper.load_sub_program()
        sbom1.pop("compositions")
        sbom2.pop("compositions")
        sbom_merged = helper.load_governing_program_merged_sub_program()
        merged_sbom = merge.merge([sbom1, sbom2])
        sbom_merged.pop("compositions")
        self.assertTrue(helper.compare_sboms(merged_sbom, sbom_merged))

    def test_merge_metadata_component_is_independent_of_components_key(self) -> None:
        sbom_1 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "app",
                    "type": "application",
                    "name": "Acme Application",
                    "version": "1.0.0",
                }
            },
        }

        sbom_2 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "second",
                    "type": "application",
                    "name": "Second app",
                    "version": "1.0.0",
                }
            },
        }

        expected = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "app",
                    "type": "application",
                    "name": "Acme Application",
                    "version": "1.0.0",
                }
            },
            "components": [
                {
                    "bom-ref": "second",
                    "type": "application",
                    "name": "Second app",
                    "version": "1.0.0",
                }
            ],
            "dependencies": [{"ref": "app", "dependsOn": ["second"]}],
        }

        self.assertEqual(merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)]), expected)

        sbom_2_with_empty_components = copy.deepcopy(sbom_2)
        sbom_2_with_empty_components["components"] = []
        self.assertEqual(
            merge.merge([copy.deepcopy(sbom_1), sbom_2_with_empty_components]),
            expected,
        )

    def test_merge_metadata_component_updates_dependencies(self) -> None:
        sbom_1 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "app",
                    "type": "application",
                    "name": "Acme Application",
                    "version": "1.0.0",
                }
            },
            "dependencies": [{"ref": "app", "dependsOn": ["existing"]}],
        }

        sbom_2 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "second",
                    "type": "application",
                    "name": "Second app",
                    "version": "1.0.0",
                }
            },
        }

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])
        self.assertEqual(
            merged["dependencies"],
            [{"ref": "app", "dependsOn": ["existing", "second"]}],
        )

    def test_merge_metadata_component_without_bom_ref_does_not_update_dependencies(self) -> None:
        merged_sbom = {
            "metadata": {"component": {"bom-ref": "app"}},
            "dependencies": [{"ref": "app", "dependsOn": ["existing"]}],
        }
        added_sbom_without_bom_ref = {
            "metadata": {"component": {"name": "Second app", "version": "1.0.0"}}
        }

        add_merged_metadata_component_to_dependencies(merged_sbom, added_sbom_without_bom_ref)

        self.assertEqual(
            merged_sbom["dependencies"],
            [{"ref": "app", "dependsOn": ["existing"]}],
        )


class TestMergeTools(unittest.TestCase):
    def _load_reference_sbom(self, spec_version: str) -> dict:
        with open(
            "tests/auxiliary/test_validate_sboms/"
            "Acme_Application_9.1.1_ec7781220ec7781220ec778122012345_20220217T101458.cdx.json",
            "r",
            encoding="utf_8_sig",
        ) as f:
            sbom = json.load(f)
        sbom["specVersion"] = spec_version
        return sbom

    def _assert_sbom_valid_for_spec(self, sbom: dict) -> None:
        with patch("cdxev.validator.validate.logger"):
            errors = validate_sbom(
                sbom=sbom,
                input_format="json",
                file=Path("bom.json"),
                report_format="stdout",
                report_path=Path("."),
                schema_type="custom",
                filename_regex=".*",
                schema_path=None,
            )
        self.assertEqual(errors, 0)

    def test_merge_tools_old_into_new_with_schema_validation(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [
            {"name": "legacy-tool", "vendor": "acme", "version": "1.0.0"}
        ]

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )
        tools = merged["metadata"]["tools"]

        self.assertIsInstance(tools, dict)
        self.assertIn("components", tools)
        self.assertEqual(tools["components"][0]["name"], "legacy-tool")
        self.assertEqual(tools["components"][0]["publisher"], "acme")
        self.assertEqual(tools["components"][0]["version"], "1.0.0")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_promotes_version_for_new_tools_with_schema_validation(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ],
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {"name": "acme"},
                }
            ],
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )
        tools = merged["metadata"]["tools"]

        self.assertIsInstance(tools, dict)
        self.assertTrue(any(tool.get("name") == "modern-tool" for tool in tools["components"]))
        self.assertEqual(tools["services"][0]["name"], "scanner-service")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_with_components_and_services(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "governing-tool",
                    "publisher": "acme",
                    "version": "3.0.0",
                }
            ],
            "services": [
                {
                    "name": "governing-service",
                    "provider": {"name": "acme"},
                }
            ],
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "sub-tool",
                    "publisher": "contoso",
                    "version": "1.1.0",
                }
            ],
            "services": [
                {
                    "name": "sub-service",
                    "provider": {"name": "contoso"},
                }
            ],
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )
        tools = merged["metadata"]["tools"]

        self.assertIsInstance(tools, dict)
        self.assertIn("components", tools)
        self.assertIn("services", tools)
        self.assertTrue(any(tool.get("name") == "governing-tool" for tool in tools["components"]))
        self.assertTrue(any(tool.get("name") == "sub-tool" for tool in tools["components"]))
        self.assertTrue(any(tool.get("name") == "governing-service" for tool in tools["services"]))
        self.assertTrue(any(tool.get("name") == "sub-service" for tool in tools["services"]))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_keeps_services_with_different_endpoints(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {"name": "acme"},
                    "endpoints": ["https://acme.example/api"],
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {"name": "acme"},
                    "endpoints": ["https://contoso.example/api"],
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        services = merged["metadata"]["tools"].get("services", [])
        self.assertEqual(len(services), 2)
        self.assertNotEqual(services[0]["endpoints"], services[1]["endpoints"])
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_keeps_components_with_different_description(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                    "description": "same identity, extra metadata",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 2)
        self.assertTrue(any(component.get("description") for component in components))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_collapses_identical_components(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 1)
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_old_into_old_with_schema_validation(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {})["tools"] = [
            {"name": "governing-legacy-tool", "vendor": "acme", "version": "1.0.0"}
        ]

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [
            {"name": "sub-legacy-tool", "vendor": "contoso", "version": "2.0.0"}
        ]

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )
        tools = merged["metadata"]["tools"]

        self.assertIsInstance(tools, list)
        self.assertTrue(any(tool.get("name") == "governing-legacy-tool" for tool in tools))
        self.assertTrue(any(tool.get("name") == "sub-legacy-tool" for tool in tools))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_old_into_old_keeps_near_duplicate_tool_with_extra_metadata(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {})["tools"] = [
            {
                "name": "legacy-tool",
                "vendor": "acme",
                "version": "1.0.0",
                "hashes": [{"alg": "MD5", "content": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
            }
        ]

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [
            {
                "name": "legacy-tool",
                "vendor": "acme",
                "version": "1.0.0",
                "hashes": [{"alg": "MD5", "content": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],
            }
        ]

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertEqual(len(tools), 2)
        self.assertNotEqual(tools[0]["hashes"], tools[1]["hashes"])
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_array_to_dict_does_not_insert_empty_version(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [{"name": "legacy-tool"}]

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tool = merged["metadata"]["tools"]["components"][0]
        self.assertEqual(tool["name"], "legacy-tool")
        self.assertNotIn("version", tool)
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_promotes_version_and_preserves_services(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [{"name": "scanner-service", "provider": {"name": "acme"}}]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        self.assertEqual(merged["specVersion"], "1.7")
        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertEqual(tools["services"][0]["provider"]["name"], "acme")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_service_provider_in_new_spec(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [{"name": "scanner-service", "provider": {"name": "acme"}}]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertEqual(len(tools["services"]), 1)
        self.assertEqual(tools["services"][0]["name"], "scanner-service")
        self.assertEqual(tools["services"][0]["provider"]["name"], "acme")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_service_provider_details_in_new_spec(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {
                        "name": "acme",
                        "url": ["https://acme.example/provider"],
                    },
                }
            ]
        }

        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        provider = merged["metadata"]["tools"]["services"][0]["provider"]
        self.assertEqual(provider["name"], "acme")
        self.assertEqual(provider["url"], ["https://acme.example/provider"])
        self.assertFalse(
            any(
                "drops" in str(call.args[0]).lower() for call in logger_mock.warning.call_args_list
            )
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_tool_component_type_in_new_spec(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "framework",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertEqual(tools["components"][0]["type"], "framework")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_tool_component_metadata_in_new_spec(self) -> None:
        original_sbom = self._load_reference_sbom("1.4")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "description": "tool description",
                    "externalReferences": [
                        {
                            "type": "website",
                            "url": "https://example.com/tool",
                        }
                    ],
                }
            ]
        }

        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        tool = merged["metadata"]["tools"]["components"][0]
        self.assertEqual(tool["name"], "modern-tool")
        self.assertEqual(tool["description"], "tool description")
        self.assertIn("externalReferences", tool)
        self.assertFalse(
            any(
                "drops component metadata fields" in str(call.args[0]).lower()
                for call in logger_mock.warning.call_args_list
            )
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_1_6_governing_legacy_array_upgrades_to_object_format(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        original_sbom.setdefault("metadata", {})["tools"] = [
            {"name": "governing-legacy-tool", "vendor": "acme", "version": "1.0.0"}
        ]

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "incoming-modern-tool",
                    "publisher": "contoso",
                    "version": "2.0.0",
                }
            ],
            "services": [{"name": "incoming-service", "provider": {"name": "contoso"}}],
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertIn("components", tools)
        self.assertIn("services", tools)
        self.assertTrue(
            any(
                component.get("name") == "governing-legacy-tool"
                for component in tools["components"]
            )
        )
        self.assertTrue(
            any(
                component.get("name") == "incoming-modern-tool"
                for component in tools["components"]
            )
        )
        self.assertTrue(
            any(service.get("name") == "incoming-service" for service in tools["services"])
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_1_4_governing_array_upgrades_for_newer_input(self) -> None:
        original_sbom = self._load_reference_sbom("1.4")
        original_sbom.setdefault("metadata", {})["tools"] = [
            {"name": "governing-legacy-tool", "vendor": "acme", "version": "1.0.0"}
        ]

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "incoming-modern-tool",
                    "publisher": "contoso",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertTrue(
            any(tool.get("name") == "governing-legacy-tool" for tool in tools["components"])
        )
        self.assertTrue(
            any(tool.get("name") == "incoming-modern-tool" for tool in tools["components"])
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_tool_external_references_in_new_spec(self) -> None:
        original_sbom = self._load_reference_sbom("1.4")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "externalReferences": [
                        {
                            "type": "website",
                            "url": "https://example.com/tool",
                        }
                    ],
                }
            ]
        }

        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertEqual(tools["components"][0]["name"], "modern-tool")
        self.assertIn("externalReferences", tools["components"][0])
        self.assertFalse(
            any(
                "drops component metadata fields" in str(call.args[0]).lower()
                and "externalreferences" in str(call.args[0]).lower()
                for call in logger_mock.warning.call_args_list
            )
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_nameless_legacy_tool_is_skipped_when_target_is_1_6(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [
            {"vendor": "acme", "version": "1.0.0"},
            {"name": "kept-tool", "vendor": "acme", "version": "2.0.0"},
        ]

        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "kept-tool")
        self.assertTrue(
            any(
                "without a usable name" in str(call.args[0]).lower()
                for call in logger_mock.warning.call_args_list
            )
        )
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_preserves_modern_tool_component_fields(self) -> None:
        original_sbom = self._load_reference_sbom("1.4")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "framework",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                    "hashes": [{"alg": "MD5", "content": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
                    "externalReferences": [
                        {
                            "type": "website",
                            "url": "https://example.com/tool",
                        }
                    ],
                    "description": "tool description",
                    "bom-ref": "tool-ref",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tool = merged["metadata"]["tools"]["components"][0]
        self.assertEqual(tool["type"], "framework")
        self.assertEqual(tool["publisher"], "acme")
        self.assertEqual(tool["description"], "tool description")
        self.assertIn("bom-ref", tool)
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_1_7_duplicate_bom_ref_is_renamed_to_unique(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "governing-tool",
                    "publisher": "acme",
                    "version": "1.0.0",
                    "bom-ref": "tool-ref",
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "incoming-tool",
                    "publisher": "contoso",
                    "version": "1.0.0",
                    "bom-ref": "tool-ref",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 2)
        refs = [component.get("bom-ref") for component in components]
        self.assertEqual(len(set(refs)), 2)
        self.assertTrue(any(ref == "tool-ref" for ref in refs))
        self.assertTrue(any(ref and ref.startswith("tool-ref-tool-") for ref in refs))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_dict_dedup_keeps_distinct_services(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {"name": "acme"},
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {"name": "contoso"},
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        services = merged["metadata"]["tools"].get("services", [])
        self.assertEqual(len(services), 2)

    def test_merge_tools_dict_dedup_keeps_services_with_provider_variant_metadata(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {
                        "name": "acme",
                    },
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "services": [
                {
                    "name": "scanner-service",
                    "provider": {
                        "name": "acme",
                        "url": "https://acme.example/provider",
                    },
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        services = merged["metadata"]["tools"].get("services", [])
        self.assertEqual(len(services), 2)

    def test_merge_tools_old_into_old_keeps_near_duplicate_with_extra_metadata(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {})["tools"] = [
            {
                "name": "legacy-tool",
                "vendor": "acme",
                "version": "1.0.0",
                "hashes": [{"alg": "MD5", "content": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
            }
        ]

        sbom_to_be_merged = self._load_reference_sbom("1.3")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = [
            {
                "name": "legacy-tool",
                "vendor": "acme",
                "version": "1.0.0",
                "hashes": [{"alg": "MD5", "content": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],
            }
        ]

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertEqual(len(tools), 2)
        self.assertNotEqual(tools[0]["hashes"], tools[1]["hashes"])
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_keeps_near_duplicate_component_with_extra_metadata(
        self,
    ) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                    "description": "same identity, extra metadata",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 2)
        self.assertTrue(any(component.get("description") for component in components))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_old_into_new_dedup_handles_type_default(self) -> None:
        governing_tools = {
            "components": [
                {
                    "name": "legacy-tool",
                    "publisher": "acme",
                    "version": "1.0.0",
                }
            ]
        }
        tools_to_be_merged = [
            {
                "name": "legacy-tool",
                "vendor": "acme",
                "version": "1.0.0",
            }
        ]

        merged_tools = merge.merge_tools(governing_tools, tools_to_be_merged)

        self.assertIsInstance(merged_tools, dict)
        components = merged_tools.get("components", [])
        self.assertEqual(len(components), 1)

    def test_merge_tools_new_into_old_without_governing_tools_uses_new_format(self) -> None:
        original_sbom = self._load_reference_sbom("1.3")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertTrue(any(tool.get("name") == "modern-tool" for tool in tools["components"]))
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_new_into_new_without_governing_tools_uses_dict_format(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        tools = merged["metadata"]["tools"]
        self.assertIsInstance(tools, dict)
        self.assertIn("components", tools)
        self.assertEqual(tools["components"][0]["name"], "modern-tool")
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_absent_in_both_sboms_keeps_tools_absent(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {}).pop("tools", None)

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        self.assertIsNone(merge.merge_tools(None, None))
        self.assertNotIn("tools", merged["metadata"])
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_malformed_spec_version_uses_valid_incoming_version(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        # Simulate a malformed specVersion that will fail to parse
        original_sbom["specVersion"] = "1.x"
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [{"type": "application", "name": "tool", "publisher": "acme"}]
        }

        # Capture logger warnings
        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        # Use the valid incoming version while retaining the parse warning.
        tools = merged["metadata"]["tools"]
        self.assertEqual(merged["specVersion"], "1.7")
        self.assertIsInstance(tools, dict)
        self.assertEqual(len(tools["components"]), 1)
        self.assertEqual(tools["components"][0]["name"], "tool")
        # Verify warning was logged for the parse failure
        self.assertTrue(
            logger_mock.warning.called, "Expected warning to be logged for malformed specVersion"
        )

    def test_merge_tools_missing_spec_version_uses_valid_incoming_version(self) -> None:
        original_sbom = self._load_reference_sbom("1.6")
        # Remove specVersion entirely
        original_sbom.pop("specVersion", None)
        original_sbom.setdefault("metadata", {}).pop("tools", None)

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [{"type": "application", "name": "tool-2", "publisher": "acme"}]
        }

        with patch("cdxev.merge.logger") as logger_mock:
            merged = merge.merge_2_sboms(
                copy.deepcopy(original_sbom),
                copy.deepcopy(sbom_to_be_merged),
            )

        # Use the valid incoming version while retaining the parse warning.
        tools = merged["metadata"]["tools"]
        self.assertEqual(merged["specVersion"], "1.7")
        self.assertIsInstance(tools, dict)
        self.assertEqual(len(tools["components"]), 1)
        self.assertEqual(tools["components"][0]["name"], "tool-2")
        self.assertTrue(
            logger_mock.warning.called, "Expected warning to be logged for missing specVersion"
        )

    def test_merge_tools_collapses_components_with_normalized_identity_fields(self) -> None:
        original_sbom = self._load_reference_sbom("1.7")
        original_sbom.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": " Modern-Tool ",
                    "publisher": " Acme ",
                    "version": "2.0.0",
                }
            ]
        }

        sbom_to_be_merged = self._load_reference_sbom("1.7")
        sbom_to_be_merged.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "acme",
                    "version": "2.0.0",
                }
            ]
        }

        merged = merge.merge_2_sboms(
            copy.deepcopy(original_sbom),
            copy.deepcopy(sbom_to_be_merged),
        )

        components = merged["metadata"]["tools"].get("components", [])
        self.assertEqual(len(components), 1)
        self._assert_sbom_valid_for_spec(merged)

    def test_merge_tools_does_not_mutate_inputs(self) -> None:
        governing_tools = {
            "components": [
                {
                    "type": "application",
                    "name": "governing-tool",
                    "publisher": "acme",
                    "version": "1.0.0",
                }
            ]
        }
        tools_to_be_merged = [
            {
                "name": "merged-tool",
                "vendor": "contoso",
                "version": "2.0.0",
            }
        ]
        governing_snapshot = copy.deepcopy(governing_tools)
        merged_snapshot = copy.deepcopy(tools_to_be_merged)

        merged_tools = merge.merge_tools(governing_tools, tools_to_be_merged)

        self.assertEqual(governing_tools, governing_snapshot)
        self.assertEqual(tools_to_be_merged, merged_snapshot)
        self.assertEqual(len(merged_tools["components"]), 2)

    def test_merge_tools_target_object_does_not_mutate_legacy_array_inputs(self) -> None:
        governing_tools = [{"name": "legacy-governing", "vendor": "acme", "version": "1.0.0"}]
        tools_to_be_merged = {
            "components": [
                {
                    "type": "application",
                    "name": "incoming-modern",
                    "publisher": "contoso",
                    "version": "2.0.0",
                }
            ]
        }
        governing_snapshot = copy.deepcopy(governing_tools)
        merged_snapshot = copy.deepcopy(tools_to_be_merged)

        merged_tools = merge.merge_tools(
            governing_tools,
            tools_to_be_merged,
            target_format="object",
        )

        self.assertEqual(governing_tools, governing_snapshot)
        self.assertEqual(tools_to_be_merged, merged_snapshot)
        self.assertIsInstance(merged_tools, dict)
        self.assertIn("components", merged_tools)
        self.assertEqual(len(merged_tools["components"]), 2)

    def test_merge_tools_target_array_converts_modern_tools(self) -> None:
        governing_tools = [{"name": "existing-tool", "vendor": "acme", "version": "1.0.0"}]
        tools_to_be_merged = {
            "components": [
                {
                    "type": "application",
                    "name": "existing-tool",
                    "publisher": "acme",
                    "version": "1.0.0",
                },
                {
                    "type": "framework",
                    "name": "modern-tool",
                    "publisher": "contoso",
                    "version": "2.0.0",
                    "hashes": [{"alg": "MD5", "content": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
                    "externalReferences": [{"type": "website", "url": "https://example.com"}],
                    "description": "not supported by the legacy tools format",
                },
            ],
            "services": [
                {
                    "name": "provider-service",
                    "provider": {
                        "name": "provider-vendor",
                        "url": ["https://provider.example"],
                    },
                },
                {"provider": {"url": ["https://unnamed-provider.example"]}},
            ],
        }

        with patch("cdxev.merge.logger") as logger_mock:
            merged_tools = merge.merge_tools(
                governing_tools,
                tools_to_be_merged,
                target_format="array",
            )

        self.assertIsInstance(merged_tools, list)
        self.assertEqual(len(merged_tools), 4)
        self.assertEqual(merged_tools[0]["name"], "existing-tool")
        self.assertEqual(merged_tools[1]["name"], "modern-tool")
        self.assertEqual(merged_tools[1]["vendor"], "contoso")
        self.assertIn("hashes", merged_tools[1])
        self.assertIn("externalReferences", merged_tools[1])
        self.assertEqual(merged_tools[2]["vendor"], "provider-vendor")
        self.assertEqual(merged_tools[3], {})

        warnings = [str(call.args[0]).lower() for call in logger_mock.warning.call_args_list]
        self.assertTrue(any("drops component type information" in warning for warning in warnings))
        self.assertTrue(any("drops component metadata fields" in warning for warning in warnings))
        self.assertTrue(
            any("drops the service/component distinction" in warning for warning in warnings)
        )
        self.assertTrue(any("drops additional provider fields" in warning for warning in warnings))
        self.assertTrue(any("no usable provider.name" in warning for warning in warnings))


class TestMergeToolsBomRefUniqueness(unittest.TestCase):
    def _make_sbom(
        self,
        *,
        metadata_component: dict | None = None,
        components: list[dict] | None = None,
        tools: dict | list | None = None,
        dependencies: list[dict] | None = None,
        compositions: list[dict] | None = None,
        vulnerabilities: list[dict] | None = None,
        spec_version: str = "1.6",
    ) -> dict:
        sbom: dict = {
            "$schema": f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": spec_version,
            "metadata": {},
            "components": components or [],
        }

        if metadata_component is not None:
            sbom["metadata"]["component"] = metadata_component
        if tools is not None:
            sbom["metadata"]["tools"] = tools
        if dependencies is not None:
            sbom["dependencies"] = dependencies
        if compositions is not None:
            sbom["compositions"] = compositions
        if vulnerabilities is not None:
            sbom["vulnerabilities"] = vulnerabilities

        return sbom

    def _collect_all_entity_refs(self, sbom: dict) -> list[str]:
        refs: list[str] = []

        def _add_ref(component: dict) -> None:
            ref = component.get("bom-ref")
            if isinstance(ref, str) and ref:
                refs.append(ref)

        metadata_component = sbom.get("metadata", {}).get("component")
        if isinstance(metadata_component, dict):
            _add_ref(metadata_component)

        for component in sbom.get("components", []):
            if not isinstance(component, dict):
                continue
            _add_ref(component)
            nested = component.get("components", [])
            if isinstance(nested, list):
                for subcomponent in merge.extract_components(nested):
                    if isinstance(subcomponent, dict):
                        _add_ref(subcomponent)

        tools = sbom.get("metadata", {}).get("tools")
        if isinstance(tools, dict):
            for key in ("components", "services"):
                values = tools.get(key, [])
                if not isinstance(values, list):
                    continue
                for value in values:
                    if isinstance(value, dict):
                        _add_ref(value)

        return refs

    def test_tool_ref_collides_with_component_ref_is_made_unique(self) -> None:
        sbom_1 = self._make_sbom(
            components=[
                {
                    "bom-ref": "shared-ref",
                    "type": "library",
                    "name": "component-a",
                    "version": "1.0.0",
                }
            ]
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "shared-ref",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        refs = self._collect_all_entity_refs(merged)
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(merged["components"][0]["bom-ref"], "shared-ref")

    def test_tool_ref_collides_with_metadata_component_ref_is_made_unique(self) -> None:
        sbom_1 = self._make_sbom(
            metadata_component={
                "bom-ref": "meta-ref",
                "type": "application",
                "name": "app-a",
                "version": "1.0.0",
            }
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "meta-ref",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        refs = self._collect_all_entity_refs(merged)
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(merged["metadata"]["component"]["bom-ref"], "meta-ref")

    def test_tool_ref_collides_with_nested_component_ref_is_made_unique(self) -> None:
        sbom_1 = self._make_sbom(
            components=[
                {
                    "bom-ref": "root-ref",
                    "type": "application",
                    "name": "root",
                    "version": "1.0.0",
                    "components": [
                        {
                            "bom-ref": "nested-ref",
                            "type": "library",
                            "name": "nested",
                            "version": "1.0.0",
                        }
                    ],
                }
            ]
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "nested-ref",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        refs = self._collect_all_entity_refs(merged)
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(merged["components"][0]["components"][0]["bom-ref"], "nested-ref")

    def test_renamed_ref_is_updated_in_dependencies_and_vulnerabilities(self) -> None:
        # This test forces renaming of a regular component ref by colliding it
        # with a tool ref; dependencies/affects then must follow the new component ref.
        sbom_1 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "shared-ref",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            },
            dependencies=[{"ref": "tool-root", "dependsOn": []}],
        )
        sbom_2 = self._make_sbom(
            components=[
                {
                    "bom-ref": "shared-ref",
                    "type": "library",
                    "name": "component-a",
                    "version": "1.0.0",
                }
            ],
            dependencies=[{"ref": "root", "dependsOn": ["shared-ref"]}],
            vulnerabilities=[
                {
                    "id": "CVE-0000-0100",
                    "affects": [{"ref": "shared-ref"}],
                }
            ],
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        component_ref = merged["components"][0]["bom-ref"]
        self.assertNotEqual(component_ref, "shared-ref")

        dependency = merged["dependencies"][0]
        self.assertIn(component_ref, dependency.get("dependsOn", []))
        self.assertNotIn("shared-ref", dependency.get("dependsOn", []))

        affects_refs = [
            affect.get("ref")
            for vulnerability in merged.get("vulnerabilities", [])
            for affect in vulnerability.get("affects", [])
        ]
        self.assertIn(component_ref, affects_refs)
        self.assertNotIn("shared-ref", affects_refs)

    def test_multiple_tools_across_inputs_sharing_one_ref_all_unique(self) -> None:
        sbom_1 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            }
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref",
                        "type": "application",
                        "name": "tool-b",
                        "version": "1.0.0",
                    }
                ]
            }
        )
        sbom_3 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref",
                        "type": "application",
                        "name": "tool-c",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2), copy.deepcopy(sbom_3)])
        tool_refs = [
            component.get("bom-ref")
            for component in merged.get("metadata", {}).get("tools", {}).get("components", [])
        ]

        self.assertEqual(len(tool_refs), 3)
        self.assertEqual(len(set(tool_refs)), 3)

    def test_shared_identity_tool_and_component_converge_to_same_ref(self) -> None:
        sbom_1 = self._make_sbom(
            components=[
                {
                    "bom-ref": "component-ref",
                    "type": "application",
                    "name": "same-identity",
                    "version": "1.0.0",
                }
            ]
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref",
                        "type": "application",
                        "name": "same-identity",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        component_ref = merged["components"][0]["bom-ref"]
        tool_ref = merged["metadata"]["tools"]["components"][0]["bom-ref"]
        self.assertEqual(component_ref, tool_ref)
        self.assertNotIn(tool_ref, {"component-ref", "tool-ref"} - {component_ref})

    def test_same_ref_different_identity_tool_and_component_are_split(self) -> None:
        sbom_1 = self._make_sbom(
            components=[
                {
                    "bom-ref": "shared-ref",
                    "type": "application",
                    "name": "component-a",
                    "version": "1.0.0",
                }
            ]
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "shared-ref",
                        "type": "application",
                        "name": "component-b",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        component_ref = merged["components"][0]["bom-ref"]
        tool_ref = merged["metadata"]["tools"]["components"][0]["bom-ref"]
        self.assertNotEqual(component_ref, tool_ref)

    def test_no_collision_leaves_tool_refs_unchanged(self) -> None:
        sbom_1 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref-a",
                        "type": "application",
                        "name": "tool-a",
                        "version": "1.0.0",
                    }
                ]
            }
        )
        sbom_2 = self._make_sbom(
            tools={
                "components": [
                    {
                        "bom-ref": "tool-ref-b",
                        "type": "application",
                        "name": "tool-b",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])
        refs = {
            component.get("bom-ref")
            for component in merged.get("metadata", {}).get("tools", {}).get("components", [])
        }
        self.assertEqual(refs, {"tool-ref-a", "tool-ref-b"})

    def test_legacy_array_tools_without_bom_refs_are_unaffected(self) -> None:
        sbom_1 = self._make_sbom(
            tools=[
                {
                    "name": "legacy-tool-a",
                    "vendor": "acme",
                    "version": "1.0.0",
                }
            ],
            spec_version="1.4",
        )
        sbom_2 = self._make_sbom(
            tools=[
                {
                    "name": "legacy-tool-b",
                    "vendor": "contoso",
                    "version": "2.0.0",
                }
            ],
            spec_version="1.4",
        )

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)])

        self.assertIsInstance(merged.get("metadata", {}).get("tools"), list)
        names = [tool.get("name") for tool in merged["metadata"]["tools"]]
        self.assertIn("legacy-tool-a", names)
        self.assertIn("legacy-tool-b", names)


class TestMergeSeveralSboms(unittest.TestCase):
    def test_merge_3_sboms_vulnerability_identity_after_intermediate_merge(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-7158",
                    "analysis": {"state": "not_affected"},
                    "affects": [
                        {
                            "ref": "vtep_application",
                            "versions": [{"status": "unaffected", "version": "1.10.0"}],
                        }
                    ],
                }
            ],
        }

        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-7158",
                    "analysis": {"state": "not_affected"},
                    "affects": [
                        {
                            "ref": "vtep_bootloader",
                            "versions": [{"status": "unaffected", "version": "5.1.0"}],
                        }
                    ],
                }
            ],
        }

        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-7158",
                    "analysis": {"state": "not_affected"},
                    "affects": [
                        {
                            "ref": "vtep_bootselector",
                            "versions": [{"status": "unaffected", "version": "1.0.0"}],
                        }
                    ],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 1)
        refs = {affected.get("ref") for affected in vulnerabilities[0].get("affects", [])}
        self.assertSetEqual(
            refs,
            {"vtep_application", "vtep_bootloader", "vtep_bootselector"},
        )

    def test_merge_3_sboms_alias_only_match(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-A",
                    "references": [{"id": "GHSA-shared"}],
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-a", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-B",
                    "references": [{"id": "GHSA-shared"}],
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-b", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-C",
                    "references": [{"id": "GHSA-shared"}],
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-c", "versions": [{"status": "affected"}]}],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 1)
        refs = {affected.get("ref") for affected in vulnerabilities[0].get("affects", [])}
        self.assertSetEqual(refs, {"comp-a", "comp-b", "comp-c"})

    def test_merge_3_sboms_distinct_vulns_not_over_merged(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-1",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-1", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-2", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-3",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-3", "versions": [{"status": "affected"}]}],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 3)
        refs = {
            affected.get("ref")
            for vulnerability in vulnerabilities
            for affected in vulnerability.get("affects", [])
        }
        self.assertSetEqual(refs, {"comp-1", "comp-2", "comp-3"})

    def test_merge_3_sboms_empty_id_vulns_preserve_affects(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "empty-1", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "empty-2", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "empty-3", "versions": [{"status": "affected"}]}],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 3)
        refs = {
            affected.get("ref")
            for vulnerability in vulnerabilities
            for affected in vulnerability.get("affects", [])
        }
        self.assertSetEqual(refs, {"empty-1", "empty-2", "empty-3"})

    def test_merge_4_sboms_intermediate_mutation(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-1111",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-1", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-1111",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-2", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-1111",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-3", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_4 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-2023-1111",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "comp-4", "versions": [{"status": "affected"}]}],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3, sbom_4])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 1)
        refs = {affected.get("ref") for affected in vulnerabilities[0].get("affects", [])}
        self.assertSetEqual(refs, {"comp-1", "comp-2", "comp-3", "comp-4"})

    def test_merge_3_sboms_differing_analysis_state(self) -> None:
        sbom_1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-STATE",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "state-1", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_2 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-STATE",
                    "analysis": {"state": "false_positive"},
                    "affects": [{"ref": "state-2", "versions": [{"status": "affected"}]}],
                }
            ],
        }
        sbom_3 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": "CVE-STATE",
                    "analysis": {"state": "exploitable"},
                    "affects": [{"ref": "state-3", "versions": [{"status": "affected"}]}],
                }
            ],
        }

        merged_bom = merge.merge([sbom_1, sbom_2, sbom_3])
        vulnerabilities = merged_bom.get("vulnerabilities", [])

        self.assertEqual(len(vulnerabilities), 3)
        refs_by_state = {
            vulnerability.get("analysis", {}).get("state", ""): {
                affected.get("ref") for affected in vulnerability.get("affects", [])
            }
            for vulnerability in vulnerabilities
        }
        self.assertDictEqual(
            refs_by_state,
            {
                "not_affected": {"state-1"},
                "false_positive": {"state-2"},
                "exploitable": {"state-3"},
            },
        )

    def _load_reference_sbom(self, spec_version: str) -> dict:
        with open(
            "tests/auxiliary/test_validate_sboms/"
            "Acme_Application_9.1.1_ec7781220ec7781220ec778122012345_20220217T101458.cdx.json",
            "r",
            encoding="utf_8_sig",
        ) as f:
            sbom = json.load(f)
        sbom["specVersion"] = spec_version
        return sbom

    def _assert_sbom_valid_for_spec(self, sbom: dict) -> None:
        with patch("cdxev.validator.validate.logger"):
            errors = validate_sbom(
                sbom=sbom,
                input_format="json",
                file=Path("bom.json"),
                report_format="stdout",
                report_path=Path("."),
                schema_type="custom",
                filename_regex=".*",
                schema_path=None,
            )
        self.assertEqual(errors, 0)

    def test_merge_3_sboms(self) -> None:
        governing_program = helper.load_governing_program()
        sub_program = helper.load_sub_program()
        sub_sub_program = helper.load_additional_sbom_dict()["sub_sub_program"]
        goal_sbom = helper.load_additional_sbom_dict()["merge_government_sub_sub_sub"]
        merged_bom = merge.merge([governing_program, sub_program, sub_sub_program])

        goal_sbom["specVersion"] = "1.4"
        self.assertTrue(helper.compare_sboms(merged_bom, goal_sbom))

    def test_merge_4_sboms(self) -> None:
        governing_program = helper.load_governing_program()
        sub_program = helper.load_sub_program()
        sub_sub_program = helper.load_additional_sbom_dict()["sub_sub_program"]
        goal_sbom = helper.load_additional_sbom_dict()[
            "merge_government_sub_sub_sub_and_sub_sub_2"
        ]
        sub_sub_program_2 = helper.load_additional_sbom_dict()["sub_sub_program_2"]
        merged_bom = merge.merge(
            [governing_program, sub_program, sub_sub_program, sub_sub_program_2]
        )

        goal_sbom["specVersion"] = "1.4"
        self.assertTrue(helper.compare_sboms(merged_bom, goal_sbom))

    def test_identical_metadata_bomrefs(self) -> None:
        metacomp1 = {
            "bom-ref": "app",
            "type": "application",
            "name": "foo",
        }
        metacomp2 = {
            "bom-ref": "app",
            "type": "application",
            "name": "bar",
        }
        sbom_template = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [],
            "dependencies": [],
        }

        sbom1 = sbom_template.copy()
        sbom1["metadata"] = {"component": metacomp1}
        sbom2 = sbom_template.copy()
        sbom2["metadata"] = {"component": metacomp2}

        result = merge.merge([sbom1, sbom2])

        self.assertNotEqual(
            result["metadata"]["component"]["bom-ref"],
            result["components"][0]["bom-ref"],
        )

    def test_merge_3_sboms_1_6_tools_format_follows_governing_spec(self) -> None:
        sbom_1 = self._load_reference_sbom("1.6")
        sbom_1.setdefault("metadata", {})["tools"] = [
            {"name": "legacy-tool", "vendor": "acme", "version": "1.0.0"}
        ]

        sbom_2 = self._load_reference_sbom("1.3")
        sbom_2.setdefault("metadata", {})["tools"] = [
            {"name": "legacy-tool-2", "vendor": "contoso", "version": "2.0.0"}
        ]

        sbom_3 = self._load_reference_sbom("1.7")
        sbom_3.setdefault("metadata", {})["tools"] = {
            "components": [
                {
                    "type": "application",
                    "name": "modern-tool",
                    "publisher": "fabrikam",
                    "version": "3.0.0",
                }
            ],
            "services": [
                {
                    "name": "modern-service",
                    "provider": {"name": "fabrikam"},
                }
            ],
        }

        merged = merge.merge([copy.deepcopy(sbom_1), copy.deepcopy(sbom_2), copy.deepcopy(sbom_3)])

        tools = merged.get("metadata", {}).get("tools")
        self.assertIsInstance(tools, dict)
        self.assertIn("components", tools)
        self.assertIn("services", tools)
        self.assertTrue(
            any(component.get("name") == "legacy-tool" for component in tools["components"])
        )
        self.assertTrue(
            any(component.get("name") == "legacy-tool-2" for component in tools["components"])
        )
        self.assertTrue(
            any(component.get("name") == "modern-tool" for component in tools["components"])
        )
        self.assertTrue(
            any(service.get("name") == "modern-service" for service in tools["services"])
        )
        self._assert_sbom_valid_for_spec(merged)


class TestMergeComponents(unittest.TestCase):
    @staticmethod
    def _sbom_with_component(properties=None) -> dict:
        component = {
            "type": "library",
            "name": "shared-component",
            "version": "1.0.0",
        }
        if properties is not None:
            component["properties"] = properties
        return {"components": [component]}

    def test_merge_components(self) -> None:
        sections = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_sbom = sections["merge.input_1"]
        new_sbom = sections["merge.input_2"]
        merge.make_bom_refs_unique([original_sbom, new_sbom])
        merge.unify_bom_refs([original_sbom, new_sbom])

        goal_sbom = sections["test_merge_replace_ref_goal"]

        merged_components = merge.merge_components(original_sbom, new_sbom)
        self.assertEqual(merged_components, goal_sbom["components"])

    def test_merge_duplicate_component_properties(self) -> None:
        governing_properties = [
            {"name": "governing", "value": "first"},
            {"name": "duplicate", "value": "same"},
            {"name": "same-name", "value": "first"},
        ]
        incoming_properties = [
            {"name": "duplicate", "value": "same"},
            {"name": "incoming", "value": "second"},
            {"name": "same-name", "value": "second"},
        ]

        result = merge.merge(
            [
                self._sbom_with_component(governing_properties),
                self._sbom_with_component(incoming_properties),
            ]
        )

        self.assertEqual(
            result["components"][0]["properties"],
            [
                {"name": "governing", "value": "first"},
                {"name": "duplicate", "value": "same"},
                {"name": "same-name", "value": "first"},
                {"name": "incoming", "value": "second"},
                {"name": "same-name", "value": "second"},
            ],
        )

    def test_merge_duplicate_component_optional_properties(self) -> None:
        incoming_properties = [{"name": "incoming", "value": "second"}]

        result = merge.merge(
            [
                self._sbom_with_component(),
                self._sbom_with_component(incoming_properties),
            ]
        )
        self.assertEqual(result["components"][0]["properties"], incoming_properties)

        result_without_properties = merge.merge(
            [self._sbom_with_component(), self._sbom_with_component()]
        )
        self.assertNotIn("properties", result_without_properties["components"][0])

    def test_merge_duplicate_component_properties_from_multiple_sboms(self) -> None:
        result = merge.merge(
            [
                self._sbom_with_component(),
                self._sbom_with_component([{"name": "source", "value": "second"}]),
                self._sbom_with_component([{"name": "source", "value": "third"}]),
            ]
        )

        self.assertEqual(
            result["components"][0]["properties"],
            [
                {"name": "source", "value": "second"},
                {"name": "source", "value": "third"},
            ],
        )

    def test_merge_nested_duplicate_component_properties(self) -> None:
        governing = self._sbom_with_component()
        governing["components"][0]["components"] = [
            {
                "type": "library",
                "name": "nested-component",
                "version": "1.0.0",
            }
        ]
        incoming = copy.deepcopy(governing)
        incoming["components"][0]["components"][0]["properties"] = [
            {"name": "nested", "value": "present"}
        ]

        result = merge.merge([governing, incoming], hierarchical=True)

        self.assertEqual(
            result["components"][0]["components"][0]["properties"],
            [{"name": "nested", "value": "present"}],
        )

    def test_filter_component(self) -> None:
        # considered test cases:
        # - top level component present, sub component not
        # - top level component not present, sublevel component present
        #   sub_sub component not present
        # - top level not present, sub_sub present
        components = helper.load_sections_for_test_sbom()["hierarchical_components"]
        present_components = [
            ComponentIdentity.create(components["component_1"], allow_unsafe=True),
            ComponentIdentity.create(components["component_3"], allow_unsafe=True),
            ComponentIdentity.create(components["component_2_sub_1"], allow_unsafe=True),
            ComponentIdentity.create(components["component_4_sub_1_sub_2"], allow_unsafe=True),
        ]

        new_components = helper.load_sections_for_test_sbom()[
            "test_filter_component_new_components"
        ]
        components["component_1"]["components"] = [components["component_1_sub_1"]]

        add_to_existing: dict[ComponentIdentity, dict] = {}

        merge.filter_component(
            present_components,
            new_components,
            add_to_existing,
        )

        add_to_existing_expected = {
            ComponentIdentity.create(components["component_1"], allow_unsafe=True): [
                components["component_1_sub_1"]
            ],
            ComponentIdentity.create(components["component_2_sub_1"], allow_unsafe=True): [
                components["component_2_sub_1_sub_1"]
            ],
        }

        add_to_existing_identical = True
        for key in add_to_existing_expected.keys():
            if add_to_existing_expected[key] != add_to_existing[key]:
                add_to_existing_identical = False

        self.assertTrue(len(add_to_existing.keys()) == len(add_to_existing_expected.keys()))
        self.assertTrue(add_to_existing_identical)

    def test_individual_merge_cases(self) -> None:
        test_cases = helper.load_sections_for_test_sbom()["singled_out_test_cases"]

        for key in test_cases.keys():
            original = test_cases[key]["original"]
            new = test_cases[key]["new"]
            merged_hr = test_cases[key]["merged_hr"]
            merged_nm = test_cases[key]["merged_normal"]
            merged_hierarchical = merge.merge_components(
                copy.deepcopy({"components": original}),
                copy.deepcopy({"components": new}),
                hierarchical=True,
            )
            merged_normal = merge.merge_components(
                copy.deepcopy({"components": original}),
                copy.deepcopy({"components": new}),
            )

            self.assertCountEqual(merged_hierarchical, merged_hr)
            self.assertCountEqual(merged_normal, merged_nm)

    def test_merge_hierarchical(self) -> None:
        new_components = helper.load_sections_for_test_sbom()[
            "test_merge_hierarchical_new_components"
        ]
        present_components = helper.load_sections_for_test_sbom()[
            "test_merge_hierarchical_present_components"
        ]

        merged_components = merge.merge_components(
            {"components": present_components},
            {"components": new_components},
            hierarchical=True,
        )

        expected_components = helper.load_sections_for_test_sbom()["hierarchical_expected"]

        self.assertEqual(merged_components, expected_components)

    def test_merge_deduplicated_bomrefs(self) -> None:
        sbom_1 = helper.load_dict_from_json("duplicate_bomrefs_variant_1.json")
        sbom_2 = helper.load_dict_from_json("duplicate_bomrefs_variant_2.json")

        merged = merge.merge((sbom_1, sbom_2), hierarchical=False)
        refs_merged = _collect_all_refs(merged)

        # Find duplicate bom-refs in merge result
        counter = Counter(refs_merged)
        duplicates = [ref for ref, count in counter.items() if count > 1]

        self.assertEqual(
            [],
            duplicates,
        )

    def test_merge_hierarchical_deduplicated_bomrefs(self) -> None:
        sbom_1 = helper.load_dict_from_json("duplicate_bomrefs_variant_1.json")
        sbom_2 = helper.load_dict_from_json("duplicate_bomrefs_variant_2.json")

        merged = merge.merge((sbom_1, sbom_2), hierarchical=True)
        refs_merged = _collect_all_refs(merged)

        # Find duplicate bom-refs in merge result
        counter = Counter(refs_merged)
        duplicates = [ref for ref, count in counter.items() if count > 1]

        self.assertEqual(
            [],
            duplicates,
        )

    def test_component_ref_collision_with_retained_non_component(self) -> None:
        sbom_1 = _build_sbom(
            [_build_component("a", "a")],
            vulnerabilities=[{"bom-ref": "x", "id": "CVE-1"}],
        )
        sbom_2 = _build_sbom(
            [_build_component("b", "x")],
            vulnerabilities=[{"id": "CVE-2", "affects": [{"ref": "x"}]}],
        )

        for hierarchical in (False, True):
            with self.subTest(hierarchical=hierarchical):
                merged = merge.merge(
                    [copy.deepcopy(sbom_1), copy.deepcopy(sbom_2)],
                    hierarchical=hierarchical,
                )
                refs = _collect_all_refs(merged)
                self.assertEqual([], [ref for ref, count in Counter(refs).items() if count > 1])
                component_b = next(
                    component
                    for component in extract_components(merged["components"])
                    if component["name"] == "b"
                )
                self.assertEqual(
                    component_b["bom-ref"], merged["vulnerabilities"][1]["affects"][0]["ref"]
                )

    def test_non_component_ref_collision_with_later_component(self) -> None:
        sbom_1 = _build_sbom([_build_component("a", "x")])
        sbom_2 = _build_sbom(
            [_build_component("b", "b")],
            vulnerabilities=[{"bom-ref": "x", "id": "CVE-2"}],
        )

        merged = merge.merge([sbom_1, sbom_2])
        refs = _collect_all_refs(merged)
        self.assertEqual([], [ref for ref, count in Counter(refs).items() if count > 1])

    def test_component_ref_collision_from_first_input_in_third_input(self) -> None:
        sbom_1 = _build_sbom(
            [_build_component("a", "a")],
            vulnerabilities=[{"bom-ref": "x", "id": "CVE-1"}],
        )
        sbom_2 = _build_sbom([_build_component("c", "c")])
        sbom_3 = _build_sbom([_build_component("b", "x")])

        merged = merge.merge([sbom_1, sbom_2, sbom_3])
        refs = _collect_all_refs(merged)
        self.assertEqual([], [ref for ref, count in Counter(refs).items() if count > 1])

    def test_hierarchical_single_level_preserves_refs_and_updates_links(self) -> None:
        governing = _build_sbom(
            [_build_component("compA", "compA")],
            dependencies=[{"ref": "compA", "dependsOn": []}],
            compositions=[],
        )
        incoming_child = _build_component("subcompA", "foo/bar")
        incoming = _build_sbom(
            [_build_component("compA", "foo", children=[incoming_child])],
            dependencies=[
                {"ref": "foo", "dependsOn": ["foo/bar"]},
                {"ref": "foo/bar", "dependsOn": []},
            ],
            compositions=[{"aggregate": "complete", "assemblies": ["foo/bar"]}],
            vulnerabilities=[{"id": "CVE-0000-0001", "affects": [{"ref": "foo/bar"}]}],
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        comp_a = _find_component(merged, "compA")
        self.assertEqual(comp_a["components"][0]["bom-ref"], "compA/bar")
        self.assertEqual(merged["dependencies"][0]["dependsOn"], ["compA/bar"])
        self.assertEqual(merged["compositions"][0]["assemblies"], ["compA/bar"])
        self.assertEqual(
            merged["vulnerabilities"][0]["affects"][0]["ref"],
            "compA/bar",
        )
        _assert_no_dangling_refs(merged)

    def test_hierarchical_rebases_full_path_style_subtree(self) -> None:
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[
                                _build_component(
                                    "mid",
                                    "root/mid",
                                    children=[_build_component("leaf", "root/mid/leaf")],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        self.assertEqual(_find_component(merged, "G/root")["name"], "root")
        self.assertEqual(_find_component(merged, "G/root/mid")["name"], "mid")
        self.assertEqual(_find_component(merged, "G/root/mid/leaf")["name"], "leaf")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_rebases_non_path_style_refs(self) -> None:
        """Non-path-like refs (PURLs, UUIDs) get full ref prepended with parent/."""
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component("pkg-child", "pkg:npm/foo@1.0"),
                        _build_component("uuid-child", "3f2a9c2b-4d5e-4f6a-8b7c-123456789abc"),
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # Full ref prepending: "pkg:npm/foo@1.0" -> "G/pkg:npm/foo@1.0", "uuid..." -> "G/uuid..."
        self.assertEqual(_find_component(merged, "G/pkg:npm/foo@1.0")["name"], "pkg-child")
        self.assertEqual(
            _find_component(merged, "G/3f2a9c2b-4d5e-4f6a-8b7c-123456789abc")["name"],
            "uuid-child",
        )

    def test_hierarchical_mixed_subtree_rebases_all_branches(self) -> None:
        """With the simplification, all leaf components are rebased with segment extraction."""
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[_build_component("leaf", "root/leaf")],
                        ),
                        _build_component("pkg-child", "pkg:npm/foo@1.0"),
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        self.assertEqual(_find_component(merged, "G/root")["name"], "root")
        self.assertEqual(_find_component(merged, "G/root/leaf")["name"], "leaf")
        # Non-hierarchical refs with "/" preserve their full identity when rebased.
        self.assertEqual(_find_component(merged, "G/pkg:npm/foo@1.0")["name"], "pkg-child")

    def test_hierarchical_rebases_even_with_broken_path_patterns(self) -> None:
        """With simplification, rebasing continues even with path pattern breaks."""
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "compA",
                            "compA",
                            children=[
                                _build_component(
                                    "sub",
                                    "compA/sub",
                                    children=[
                                        _build_component(
                                            "leaf",
                                            "frobnicate/leaf",
                                            children=[
                                                _build_component(
                                                    "deep",
                                                    "frobnicate/leaf/deeper",
                                                )
                                            ],
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # Even though "frobnicate/leaf" breaks the parent pattern, it still gets rebased.
        self.assertEqual(_find_component(merged, "G/compA")["name"], "compA")
        self.assertEqual(_find_component(merged, "G/compA/sub")["name"], "sub")
        self.assertEqual(
            _find_component(merged, "G/compA/sub/frobnicate/leaf")["name"],
            "leaf",
        )
        self.assertEqual(
            _find_component(merged, "G/compA/sub/frobnicate/leaf/deeper")["name"],
            "deep",
        )
        _assert_no_dangling_refs(merged)

    def test_hierarchical_detects_paths_before_uniquification(self) -> None:
        governing = _build_sbom([_build_component("G", "G")])
        colliding = _build_sbom([_build_component("collision", "compA")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "compA",
                            "compA",
                            children=[_build_component("sub", "compA/sub")],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(colliding), copy.deepcopy(incoming)],
            hierarchical=True,
        )

        self.assertEqual(_find_component(merged, "G/compA")["name"], "compA")
        self.assertEqual(_find_component(merged, "G/compA/sub")["name"], "sub")

    def test_hierarchical_rebased_collision_gets_incrementing_suffixes(self) -> None:
        governing = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[_build_component("existing-root", "G/root")],
                )
            ]
        )
        incoming_1 = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root-one",
                            "root",
                            children=[_build_component("leaf-one", "root/leaf")],
                        )
                    ],
                )
            ]
        )
        incoming_2 = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root-two",
                            "root",
                            children=[_build_component("leaf-two", "root/leaf2")],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [
                copy.deepcopy(governing),
                copy.deepcopy(incoming_1),
                copy.deepcopy(incoming_2),
            ],
            hierarchical=True,
        )

        self.assertEqual(_find_component(merged, "G/root")["name"], "existing-root")
        self.assertEqual(_find_component(merged, "G/root-1")["name"], "root-one")
        self.assertEqual(_find_component(merged, "G/root-1/leaf")["name"], "leaf-one")
        self.assertEqual(_find_component(merged, "G/root-2")["name"], "root-two")
        self.assertEqual(_find_component(merged, "G/root-2/leaf2")["name"], "leaf-two")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_merge_is_idempotent_for_rebased_refs(self) -> None:
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[_build_component("leaf", "root/leaf")],
                        )
                    ],
                )
            ]
        )

        merged_once = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)],
            hierarchical=True,
        )
        merged_snapshot = copy.deepcopy(merged_once)

        merged_twice = merge.merge(
            [merged_once, copy.deepcopy(incoming)],
            hierarchical=True,
        )

        self.assertEqual(merged_twice, merged_snapshot)
        self.assertFalse(
            any(ref.startswith("G/G/") for ref in _collect_component_refs(merged_twice))
        )

    def test_non_hierarchical_merge_leaves_refs_unchanged(self) -> None:
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[_build_component("leaf", "root/leaf")],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=False
        )

        self.assertEqual(_find_component(merged, "root")["name"], "root")
        self.assertEqual(_find_component(merged, "root/leaf")["name"], "leaf")
        self.assertNotIn("G/root", _collect_component_refs(merged))

    def test_hierarchical_parent_without_bom_ref_leaves_children_unchanged(self) -> None:
        """When parent has no explicit bom-ref, generated ref causes rebasing."""
        governing = _build_sbom([_build_component("G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[_build_component("leaf", "root/leaf")],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        parent = next(component for component in merged["components"] if component["name"] == "G")
        # Parent gets a generated bom-ref from make_bom_refs_unique, so children get rebased
        parent_ref = parent.get("bom-ref", "")
        self.assertTrue(parent_ref, "Parent should have a generated bom-ref")
        # Children refs are rebased with the parent's generated ref
        self.assertEqual(parent["components"][0]["bom-ref"], parent_ref + "/root")
        self.assertEqual(
            parent["components"][0]["components"][0]["bom-ref"], parent_ref + "/root/leaf"
        )

    def test_hierarchical_rebases_hyphenated_sibling_ref(self) -> None:
        # With simplification, all relocated children get rebased, even non-path-like names.
        governing = _build_sbom([_build_component("app", "app")])
        incoming = _build_sbom(
            [
                _build_component(
                    "app",
                    "app",
                    children=[_build_component("logger", "app-logger")],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # Now app-logger is rebased to app/app-logger because it's relocated to app.
        self.assertEqual(_find_component(merged, "app/app-logger")["name"], "logger")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_rebases_dotted_and_underscored_sibling_refs(self) -> None:
        # With simplification, all relocated children get rebased with segment extraction.
        governing = _build_sbom([_build_component("app", "app")])
        incoming = _build_sbom(
            [
                _build_component(
                    "app",
                    "app",
                    children=[
                        _build_component("core", "app.core"),
                        _build_component("util", "app_util"),
                        _build_component("scoped", "app@2"),
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # All refs are rebased (no "/" in these refs, so segment = full ref).
        self.assertEqual(_find_component(merged, "app/app.core")["name"], "core")
        self.assertEqual(_find_component(merged, "app/app_util")["name"], "util")
        self.assertEqual(_find_component(merged, "app/app@2")["name"], "scoped")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_rebased_refs_update_dependency_links(self) -> None:
        # With simplification, non-path-like refs are also rebased and all cross-refs updated.
        governing = _build_sbom(
            [_build_component("app", "app")],
            dependencies=[{"ref": "app", "dependsOn": []}],
            compositions=[],
        )
        incoming = _build_sbom(
            [
                _build_component(
                    "app",
                    "app",
                    children=[_build_component("logger", "app-logger")],
                )
            ],
            dependencies=[
                {"ref": "app", "dependsOn": ["app-logger"]},
                {"ref": "app-logger", "dependsOn": []},
            ],
            compositions=[{"aggregate": "complete", "assemblies": ["app-logger"]}],
            vulnerabilities=[{"id": "CVE-0000-0002", "affects": [{"ref": "app-logger"}]}],
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # app-logger (no "/" in it) is rebased to app/app-logger.
        self.assertEqual(_find_component(merged, "app/app-logger")["name"], "logger")
        # All cross-references now point to app/app-logger (rewritten).
        self.assertIn("app/app-logger", merged["dependencies"][0]["dependsOn"])
        self.assertIn("app/app-logger", merged["compositions"][0]["assemblies"])
        self.assertEqual(
            merged["vulnerabilities"][0]["affects"][0]["ref"],
            "app/app-logger",
        )
        _assert_no_dangling_refs(merged)

    def test_hierarchical_slash_path_child_still_rebases(self) -> None:
        # Genuine "/" path child MUST rebase correctly (prove /fix did not break legitimate paths).
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "app",
                            "app",
                            children=[
                                _build_component("logger", "app/logger"),
                            ],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # Genuine "/" path must rebase to G/app and G/app/logger.
        self.assertEqual(_find_component(merged, "G/app")["name"], "app")
        self.assertEqual(_find_component(merged, "G/app/logger")["name"], "logger")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_rebases_root_with_path_children_when_root_not_path_child(
        self,
    ) -> None:
        # Root "root" is not a path child of parent "G", but it has slash-path children.
        # This must exercise rebase_root + has_path_style_child and set the exact new root ref.
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "root",
                            "root",
                            children=[_build_component("leaf", "root/leaf")],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)],
            hierarchical=True,
        )

        self.assertEqual(_find_component(merged, "G/root")["name"], "root")
        self.assertEqual(_find_component(merged, "G/root/leaf")["name"], "leaf")
        _assert_no_dangling_refs(merged)

    def test_hierarchical_multilevel_non_path_subtree_rebased(self) -> None:
        """Multi-level subtree with non-path-like roots: all ancestors get prefix prepended."""
        governing = _build_sbom([_build_component("G", "G")])
        incoming = _build_sbom(
            [
                _build_component(
                    "G",
                    "G",
                    children=[
                        _build_component(
                            "mylib",
                            "uuid-root-1",
                            children=[
                                _build_component(
                                    "subcomp",
                                    "uuid-child-2",
                                    children=[_build_component("deep", "uuid-leaf-3")],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # All non-path refs rebased with ancestor path prepended.
        self.assertEqual(_find_component(merged, "G/uuid-root-1")["name"], "mylib")
        self.assertEqual(_find_component(merged, "G/uuid-root-1/uuid-child-2")["name"], "subcomp")
        self.assertEqual(
            _find_component(merged, "G/uuid-root-1/uuid-child-2/uuid-leaf-3")["name"],
            "deep",
        )
        _assert_no_dangling_refs(merged)

    def test_hierarchical_prepended_ref_collision_gets_suffix(self) -> None:
        """Collision: prepended ref already exists → _ensure_unique_bom_ref appends -1, -2, …"""
        governing = _build_sbom(
            [
                _build_component(
                    "parent",
                    "parent",
                    children=[
                        _build_component("existing", "parent/child"),
                    ],
                )
            ]
        )
        incoming = _build_sbom(
            [
                _build_component(
                    "parent",
                    "parent",
                    children=[
                        _build_component("newchild", "child"),
                    ],
                )
            ]
        )

        merged = merge.merge(
            [copy.deepcopy(governing), copy.deepcopy(incoming)], hierarchical=True
        )

        # Existing "parent/child" stays.
        self.assertEqual(_find_component(merged, "parent/child")["name"], "existing")
        # New component's ref "child" becomes "parent/child-1" due to collision.
        self.assertEqual(_find_component(merged, "parent/child-1")["name"], "newchild")
        _assert_no_dangling_refs(merged)


class TestMergeDependencies(unittest.TestCase):
    def test_unified_refs_keep_all_children(self) -> None:
        for hierarchical, reverse in product((False, True), repeat=2):
            with self.subTest(hierarchical=hierarchical, reverse=reverse):
                primary = _build_sbom(
                    [_build_component("shared", "s")],
                    metadata_component=_build_component("a", "a"),
                    dependencies=[{"ref": "a", "dependsOn": ["s"]}, {"ref": "s", "dependsOn": []}],
                )
                rows = [{"ref": "s1", "dependsOn": ["x"]}, {"ref": "s2", "dependsOn": ["y"]}]
                secondary = _build_sbom(
                    [
                        _build_component("shared", "s1"),
                        _build_component("shared", "s2"),
                        _build_component("x", "x"),
                        _build_component("y", "y"),
                    ],
                    metadata_component=_build_component("b", "b"),
                    dependencies=[
                        {"ref": "b", "dependsOn": ["s1", "s2"]},
                        *(reversed(rows) if reverse else rows),
                    ],
                )
                result = merge.merge([primary, secondary], hierarchical=hierarchical)
                deps = result["dependencies"]
                shared = [row for row in deps if row["ref"] == "s"]
                self.assertEqual(len(shared), 1)
                self.assertCountEqual(shared[0]["dependsOn"], ["x", "y"])
                parent = next(row for row in deps if row["ref"] == "b")
                self.assertEqual(parent["dependsOn"], ["s"])

    def test_repeated_leaf_rows_collapse_to_one(self) -> None:
        leaf = {"ref": "s", "dependsOn": []}
        self.assertEqual(merge.merge_dependency_lists([leaf], [leaf, leaf]), [leaf])

    def test_only_shared_rows_gain_an_explicit_empty_list(self) -> None:
        self.assertEqual(
            merge.merge_dependency_lists([{"ref": "a"}, {"ref": "s"}], [{"ref": "s"}]),
            [{"ref": "s", "dependsOn": []}, {"ref": "a"}],
        )

    def test_provides_stays_separate_from_depends_on(self) -> None:
        original = [{"ref": "s", "provides": ["x"]}]
        incoming = [{"ref": "s", "provides": ["x", "y"], "dependsOn": ["z"]}]
        self.assertEqual(
            merge.merge_dependency_lists(original, incoming),
            [{"ref": "s", "provides": ["x", "y"], "dependsOn": ["z"]}],
        )

    def test_dependency_order_and_distinct_targets(self) -> None:
        original = [
            {"ref": "a"},
            {"ref": "s", "dependsOn": ["x"]},
            {"ref": "s", "dependsOn": ["y"]},
        ]
        incoming = [{"ref": "b", "dependsOn": ["s", "s"]}, {"ref": "s", "dependsOn": ["x", "z"]}]
        before = copy.deepcopy((original, incoming))
        self.assertEqual(
            merge.merge_dependency_lists(original, incoming),
            [
                {"ref": "b", "dependsOn": ["s"]},
                {"ref": "s", "dependsOn": ["x", "y", "z"]},
                {"ref": "a"},
            ],
        )
        self.assertEqual((original, incoming), before)

    def test_only_first_sbom_contains_dependencies(self) -> None:
        governing_program = helper.load_governing_program()
        sub_program = helper.load_sub_program()
        sub_program.pop("dependencies")
        merged_sbom = merge.merge([governing_program, sub_program])
        goal_sbom = helper.load_governing_program_merged_sub_program()
        goal_sbom["dependencies"] = governing_program["dependencies"]
        self.assertTrue(helper.compare_sboms(merged_sbom, goal_sbom))

    def test_only_second_sbom_contains_dependencies(self) -> None:
        governing_program = helper.load_governing_program()
        governing_program.pop("dependencies")
        sub_program = helper.load_sub_program()
        merged_sbom = merge.merge([governing_program, sub_program])
        goal_sbom = helper.load_governing_program_merged_sub_program()
        goal_sbom["dependencies"] = sub_program["dependencies"]
        self.assertTrue(helper.compare_sboms(merged_sbom, goal_sbom))


class TestMergeCompositions(unittest.TestCase):
    def test_only_first_sbom_contains_compositions(self) -> None:
        governing_program = helper.load_governing_program()
        sub_program = helper.load_sub_program()
        sub_program.pop("compositions")
        merged_sbom = merge.merge([governing_program, sub_program])
        goal_sbom = helper.load_governing_program_merged_sub_program()
        goal_sbom["compositions"] = governing_program["compositions"]
        self.assertTrue(helper.compare_sboms(merged_sbom, goal_sbom))

    def test_only_second_sbom_contains_compositions(self) -> None:
        compositions_2 = [{"aggregate": "incomplete", "assemblies": ["first_ref", "second_ref"]}]
        compositions_1: list[dict] = []
        merge.merge_compositions(compositions_1, compositions_2)
        self.assertEqual(compositions_1, compositions_2)

    def test_merge_compositions_one_aggregate(self) -> None:
        compositions_1 = [{"aggregate": "incomplete", "assemblies": ["first_ref", "second_ref"]}]
        compositions_2 = [
            {
                "aggregate": "incomplete",
                "assemblies": ["third_ref", "second_ref", "fourth_ref"],
            }
        ]
        merged_compositions = [
            {
                "aggregate": "incomplete",
                "assemblies": ["first_ref", "second_ref", "third_ref", "fourth_ref"],
            }
        ]
        merge.merge_compositions(compositions_1, compositions_2)
        self.assertEqual(compositions_1, merged_compositions)

    def test_merge_compositions_multiple_aggregates(self) -> None:
        compositions_1 = [
            {"aggregate": "incomplete", "assemblies": ["first_ref", "second_ref"]},
            {"aggregate": "complete", "assemblies": ["complete_one", "complete_two"]},
        ]
        compositions_2 = [
            {
                "aggregate": "incomplete",
                "assemblies": ["third_ref", "second_ref", "fourth_ref"],
            },
            {"aggregate": "complete", "assemblies": ["complete_three", "complete_two"]},
            {"aggregate": "unknown", "assemblies": ["unknown_one", "unknown_two"]},
        ]
        merged_compositions = [
            {
                "aggregate": "incomplete",
                "assemblies": ["first_ref", "second_ref", "third_ref", "fourth_ref"],
            },
            {
                "aggregate": "complete",
                "assemblies": ["complete_one", "complete_two", "complete_three"],
            },
            {"aggregate": "unknown", "assemblies": ["unknown_one", "unknown_two"]},
        ]
        merge.merge_compositions(compositions_1, compositions_2)
        self.assertEqual(compositions_1, merged_compositions)


class TestMergeVulnerabilities(unittest.TestCase):
    basic_vulnerability = {
        "id": "CVE-2021-44228",
        "source": {
            "name": "NVD",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        },
        "ratings": [
            {
                "source": {
                    "name": "NVD",
                    "url": "https:",
                },
                "score": 10.0,
                "severity": "critical",
                "method": "CVSSv31",
                "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            }
        ],
        "analysis": {
            "state": "exploitable",
            "response": ["will_not_fix", "update"],
            "detail": "Versions of Products ABC and JKL are affected by the vulnerability.",
        },
        "affects": [
            {
                "ref": "Product 1",
                "versions": [
                    {"version": "2.4", "status": "affected"},
                    {"version": "2.6", "status": "affected"},
                    {"range": "vers:generic/>=2.9|<=4.1", "status": "affected"},
                ],
            },
            {
                "ref": "Product 2",
                "versions": [{"range": "vers:generic/>=4.5|<=5.0", "status": "affected"}],
            },
        ],
    }

    def calculate_merged_vulnerabilities(
        self, vulnerability_1: dict, vulnerability_2: dict
    ) -> list[dict]:
        vulnerability_identities = {
            json.dumps(vulnerability_1, sort_keys=True): VulnerabilityIdentity.from_vulnerability(
                vulnerability_1
            ),
            json.dumps(vulnerability_2, sort_keys=True): VulnerabilityIdentity.from_vulnerability(
                vulnerability_2
            ),
        }
        return merge.merge_vulnerabilities(
            [vulnerability_1], [vulnerability_2], vulnerability_identities
        )

    # Same Product affected
    def test_2_different_vulnerabilities(self) -> None:
        # test 2 different vulnerabilities
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_2 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_2["id"] = "something else"
        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_2
        )
        self.assertEqual(merged_vulnerabilities, [vulnerability_1, vulnerability_2])

    def test_same_vulnerabilities_different_analysis_and_affects(self) -> None:
        # test same vulnerabilities different analysis and affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_3 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_3["analysis"]["state"] = "false_positive"
        vulnerability_3["affects"] = [
            {
                "ref": "Product 1",
                "versions": [{"version": "10", "status": "unaffected"}],
            }
        ]

        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_3
        )

        self.assertEqual(merged_vulnerabilities, [vulnerability_1, vulnerability_3])

    def test_same_vulnerabilities_different_analysis_and_same_affects(
        self,
    ) -> None:
        # test same vulnerabilities different analysis and same affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_4 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_4["analysis"]["state"] = "false_positive"
        vulnerability_4["affects"] = [
            {
                "ref": "Product 1",
                "versions": [
                    {"version": "2.4", "status": "unaffected"},
                    {"version": "2.6", "status": "unaffected"},
                ],
            }
        ]

        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_4
        )
        self.assertEqual(merged_vulnerabilities, [vulnerability_1])

    def test_same_vulnerabilities_different_analysis_and_overlapping_affects(
        self,
    ) -> None:
        # test same vulnerabilities different analysis and overlapping affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_5 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_5["analysis"]["state"] = "false_positive"
        vulnerability_5["affects"] = [
            {
                "ref": "Product 1",
                "versions": [
                    {"version": "3.0", "status": "unaffected"},
                    {"range": "vers:generic/<2.6", "status": "unaffected"},
                ],
            }
        ]
        vulnerability_5_merged = copy.deepcopy(vulnerability_5)

        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_5
        )
        vulnerability_5_merged["affects"] = [
            {
                "ref": "Product 1",
                "versions": [{"range": "vers:generic/<2.6|!=2.4", "status": "unaffected"}],
            }
        ]
        # drops one and removes the other from the range
        self.assertEqual(merged_vulnerabilities, [vulnerability_1, vulnerability_5_merged])

    def test_same_vulnerabilities_same_analysis_and_other_affects(self) -> None:
        # Merge of the same vulnerability with other affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_6 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_6["affects"] = [
            {
                "ref": "Product 1",
                "versions": [
                    {"version": "10.0", "status": "affected"},
                    {"range": "vers:generic/>20", "status": "affected"},
                ],
            }
        ]
        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_6
        )
        vulnerability_1_merged = copy.deepcopy(vulnerability_1)
        vulnerability_1_merged["affects"][0]["versions"].append(
            vulnerability_6["affects"][0]["versions"][0]
        )
        vulnerability_1_merged["affects"][0]["versions"].append(
            vulnerability_6["affects"][0]["versions"][1]
        )
        self.assertEqual(merged_vulnerabilities, [vulnerability_1_merged])

    def test_same_vulnerability(self) -> None:
        # Merge of the same vulnerability with other affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_2 = copy.deepcopy(self.basic_vulnerability)

        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_2
        )
        self.assertEqual(merged_vulnerabilities, [vulnerability_1])

    def test_merge_responses_same_vulnerability(self) -> None:
        # Merge of the same vulnerability with other affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_2 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_merged = copy.deepcopy(vulnerability_1)

        vulnerability_2["analysis"]["response"].append("another")
        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_2
        )
        vulnerability_merged["analysis"]["response"].append("another")

        self.assertEqual(merged_vulnerabilities, [vulnerability_merged])

    def test_new_product(
        self,
    ) -> None:
        # test same vulnerabilities different analysis and overlapping affects
        vulnerability_1 = copy.deepcopy(self.basic_vulnerability)
        vulnerability_2 = copy.deepcopy(self.basic_vulnerability)
        new_affects = {
            "ref": "Product 3",
            "versions": [
                {"version": "3.0", "status": "unaffected"},
                {"range": "vers:generic/<2.6", "status": "unaffected"},
            ],
        }
        vulnerability_2["affects"] = [new_affects]

        vulnerability_merged = copy.deepcopy(vulnerability_1)

        merged_vulnerabilities = self.calculate_merged_vulnerabilities(
            vulnerability_1, vulnerability_2
        )
        vulnerability_merged["affects"].append(new_affects)
        # drops one and removes the other from the range
        self.assertEqual(merged_vulnerabilities, [vulnerability_merged])

    def test_merge_vulnerabilities(self) -> None:
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]
        new_vulnerabilities = vulnerabilities["new_vulnerabilities"]
        merged_vulnerabilities = vulnerabilities["merged_vulnerabilities"]

        identities = merge.get_identities_for_vulnerabilities(
            original_vulnerabilities + new_vulnerabilities
        )
        actual_merged = merge.merge_vulnerabilities(
            original_vulnerabilities, new_vulnerabilities, identities
        )
        self.assertEqual(merged_vulnerabilities, actual_merged)

    def test_merge_only_one_vulnerabilities(self) -> None:
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]
        new_vulnerabilities = vulnerabilities["new_vulnerabilities"]

        identities_1 = merge.get_identities_for_vulnerabilities(original_vulnerabilities)

        identities_2 = merge.get_identities_for_vulnerabilities(new_vulnerabilities)

        actual_merged = merge.merge_vulnerabilities(original_vulnerabilities, [], identities_1)

        actual_merged_2 = merge.merge_vulnerabilities(new_vulnerabilities, [], identities_2)

        actual_merged_3 = merge.merge_vulnerabilities([], original_vulnerabilities, identities_1)

        actual_merged_4 = merge.merge_vulnerabilities([], new_vulnerabilities, identities_2)

        self.assertEqual(original_vulnerabilities, actual_merged)
        self.assertEqual(new_vulnerabilities, actual_merged_2)
        self.assertEqual(original_vulnerabilities, actual_merged_3)
        self.assertEqual(new_vulnerabilities, actual_merged_4)

    def test_merge_replace_ref(self) -> None:
        sections = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_sbom = sections["merge.input_1"]
        new_sbom = sections["merge.input_2"]
        goal_sbom = sections["test_merge_replace_ref_goal"]
        merged_sbom = merge.merge([original_sbom, new_sbom])

        self.assertEqual(merged_sbom, goal_sbom)

    def test_merge_with_only_vex(self) -> None:
        vulnerabilities = helper.load_sections_for_test_sbom()["merge_vulnerabilities_tests"][
            "test_merge_vulnerabilities"
        ]
        original_vulnerabilities = vulnerabilities["original_vulnerabilities"]
        new_vulnerabilities = vulnerabilities["new_vulnerabilities"]
        merged_vulnerabilities = vulnerabilities["merged_vulnerabilities"]

        actual_merged = merge.merge(
            [
                {"vulnerabilities": original_vulnerabilities},
                {"vulnerabilities": new_vulnerabilities},
            ]
        )

        self.assertEqual(actual_merged["vulnerabilities"], merged_vulnerabilities)

    def test_get_identities_for_vulnerabilities_no_id_no_references(self) -> None:
        # Regression test: a vulnerability with neither an "id" nor "references"
        # yields an empty alias list and must not raise IndexError.
        vulnerabilities = [{"affects": [{"ref": "product-a"}]}]
        identities = merge.get_identities_for_vulnerabilities(vulnerabilities)
        self.assertEqual(len(identities), 1)
        identity = next(iter(identities.values()))
        self.assertEqual(identity.id, "")
        self.assertEqual(identity.aliases, [])


class TestMergeSimilarComponents(unittest.TestCase):
    """
    Tests for the hierarchical component identity comparison used during merge.

    Keys are prioritized in this order: PURL > SWID > CPE > name/group/version.
    Comparison iterates through key types in that order and stops at the first
    type that is present on BOTH components. The components are considered
    identical when those two keys match, and different when they do not.
    """

    def setUp(self):
        self.component = {
            "type": "library",
            "name": "Library A",
            "version": "1.0.0",
            "purl": "pkg:npm/libA@1.0.0",
            "cpe": "cpe:2.3:a:example:libraryA:1.0.0:*:*:*:*:*:*:*",
            "swid": {
                "tagId": "library_A_1.0.0",
                "name": "Library A",
                "version": "1.0.0",
            },
        }
        self.sbom1 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "foo",
                    "version": "1.0.0",
                }
            },
            "components": [copy.deepcopy(self.component)],
            "dependencies": [],
        }
        self.sbom2 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "bar",
                    "type": "application",
                    "name": "bar",
                    "version": "1.0.0",
                }
            },
            "components": [self.component],
            "dependencies": [],
        }

    def test_identical_components_are_dropped(self) -> None:
        result = merge.merge([self.sbom1, self.sbom2])
        self.assertEqual(
            result["components"],
            [self.sbom1["components"][0], self.sbom2["metadata"]["component"]],
        )

    def test_comps_with_different_purl_considered_different(self) -> None:
        self.component["purl"] = "pkg:npm/newpurl"
        result = merge.merge([self.sbom1, self.sbom2])
        self.assertIn(self.component, result["components"])

    def test_comps_with_different_swid_considered_identical(self) -> None:
        self.component["swid"] = {"tagId": "newtag", "name": "new name"}
        result = merge.merge([self.sbom1, self.sbom2])
        # Same PURL wins over different SWID → component treated as identical → must be dropped.
        self.assertNotIn(self.component, result["components"])

    def test_comps_with_different_cpe_considered_identical(self) -> None:
        self.component["cpe"] = "cpe:2.3:a:example:newcpe:1.0.0:*:*:*:*:*:*:*"
        result = merge.merge([self.sbom1, self.sbom2])
        # Same PURL wins over different CPE → component treated as identical → must be dropped.
        self.assertNotIn(self.component, result["components"])

    def test_comps_with_different_name_considered_identical(self) -> None:
        self.component["name"] = "new name"
        result = merge.merge([self.sbom1, self.sbom2])
        # Same PURL wins over different name → component treated as identical → must be dropped.
        self.assertNotIn(self.component, result["components"])

    def test_comps_with_subset_of_keys_considered_identical(self) -> None:
        # A set of tests where all possible combinations of PURL, SWID, and CPE are deleted
        # from the sbom2 component before the merge. Name/version are always left behind.
        # Even with a subset of keys, the shared remaining key still identifies the components
        # as identical so the sbom2 component is dropped.
        original_component = copy.deepcopy(self.component)
        identifiers = ["cpe", "purl", "swid"]
        for test_case in chain.from_iterable(
            combinations(identifiers, r + 1) for r in range(len(identifiers))
        ):
            with self.subTest(missing_keys=test_case):
                # Use fresh deep copies each iteration: merge mutates both input SBOMs
                # (appends sbom2 metadata to sbom2 components, grows sbom1 components).
                sbom1 = copy.deepcopy(self.sbom1)
                partial_component = copy.deepcopy(original_component)
                for identifier in test_case:
                    del partial_component[identifier]
                sbom2 = copy.deepcopy(self.sbom2)
                sbom2["components"] = [partial_component]
                result = merge.merge([sbom1, sbom2])
                # The partial component shares at least one key with sbom1's component
                # → treated as identical → must be dropped from the merged result.
                self.assertNotIn(partial_component, result["components"])

    # --- SWID-level priority (no PURL on either side) ---

    def test_swid_decisive_when_purl_absent_from_both_same_swid(self) -> None:
        # Without PURL on either component, SWID becomes the deciding key.
        # Same SWID → components are identical and the duplicate is dropped.
        del self.sbom1["components"][0]["purl"]
        del self.component["purl"]
        result = merge.merge([self.sbom1, self.sbom2])
        # Both components are now value-equal → the duplicate must appear exactly once.
        self.assertEqual(result["components"].count(self.component), 1)

    def test_merge_with_minimal_swid_object_does_not_crash(self) -> None:
        # Regression: SWID objects may only contain tagId and name.
        # This must not raise an error in identity
        # comparisons during merge.
        sbom1 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {
                    "bom-ref": "aaaaaaaa-0000-0000-0000-000000000002",
                    "type": "container",
                    "name": "image-a",
                    "version": "1.0.0",
                }
            },
            "components": [
                {
                    "bom-ref": "aaaaaaaa-0000-0000-0000-000000000003",
                    "type": "operating-system",
                    "name": "alpine",
                    "version": "3.23.3",
                    "swid": {"tagId": "alpine", "name": "alpine"},
                }
            ],
            "dependencies": [],
        }

        sbom2 = {
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {
                    "bom-ref": "bbbbbbbb-0000-0000-0000-000000000002",
                    "type": "container",
                    "name": "image-b",
                    "version": "1.0.0",
                }
            },
            "components": [
                {
                    "bom-ref": "bbbbbbbb-0000-0000-0000-000000000003",
                    "type": "operating-system",
                    "name": "alpine",
                    "version": "3.23.3",
                    "swid": {"tagId": "alpine", "name": "alpine"},
                }
            ],
            "dependencies": [],
        }

        result = merge.merge([sbom1, sbom2])
        alpine_components = [
            c
            for c in result.get("components", [])
            if c.get("type") == "operating-system" and c.get("name") == "alpine"
        ]
        self.assertEqual(len(alpine_components), 1)

    def test_swid_decisive_when_purl_absent_from_both_different_swid(self) -> None:
        # Without PURL on either component, SWID is decisive.
        # Different SWID → components are different, even when CPE and coordinates match.
        del self.sbom1["components"][0]["purl"]
        del self.component["purl"]
        self.component["swid"] = {"tagId": "OTHER_tag", "name": "Library A", "version": "1.0.0"}
        result = merge.merge([self.sbom1, self.sbom2])
        # Different SWID → treated as a distinct component → must be present in the result.
        self.assertIn(self.component, result["components"])

    def test_swid_beats_cpe_same_swid_different_cpe(self) -> None:
        # SWID has higher priority than CPE.
        # When neither component has PURL but both share the same SWID,
        # a different CPE is irrelevant – the components are considered identical.
        del self.sbom1["components"][0]["purl"]
        del self.component["purl"]
        self.component["cpe"] = "cpe:2.3:a:example:OTHER:1.0.0:*:*:*:*:*:*:*"
        result = merge.merge([self.sbom1, self.sbom2])
        # Same SWID wins over different CPE → component treated as identical → must be dropped.
        self.assertNotIn(self.component, result["components"])

    # --- CPE-level priority (no PURL or SWID on either side) ---

    def test_cpe_decisive_when_purl_and_swid_absent_from_both_same_cpe(self) -> None:
        # Without PURL or SWID on either component, CPE becomes the deciding key.
        # Same CPE → components are identical.
        del self.sbom1["components"][0]["purl"]
        del self.sbom1["components"][0]["swid"]
        del self.component["purl"]
        del self.component["swid"]
        result = merge.merge([self.sbom1, self.sbom2])
        # Both components are now value-equal → the duplicate must appear exactly once.
        self.assertEqual(result["components"].count(self.component), 1)

    def test_cpe_decisive_when_purl_and_swid_absent_from_both_different_cpe(self) -> None:
        # Without PURL or SWID on either component, CPE is decisive.
        # Different CPE → components are different, even when name and version match.
        del self.sbom1["components"][0]["purl"]
        del self.sbom1["components"][0]["swid"]
        del self.component["purl"]
        del self.component["swid"]
        self.component["cpe"] = "cpe:2.3:a:example:OTHER:1.0.0:*:*:*:*:*:*:*"
        result = merge.merge([self.sbom1, self.sbom2])
        # Different CPE → treated as a distinct component → must be present in the result.
        self.assertIn(self.component, result["components"])

    # --- Coordinates-level priority (no safe keys on either side) ---

    def test_coordinates_decisive_when_no_safe_keys_shared_same_coords(self) -> None:
        # When no safe key (PURL, SWID, CPE) is present on both components,
        # name/group/version (coordinates) are the final fallback.
        # Same coordinates → components are identical.
        del self.sbom1["components"][0]["purl"]
        del self.sbom1["components"][0]["swid"]
        del self.sbom1["components"][0]["cpe"]
        del self.component["purl"]
        del self.component["swid"]
        del self.component["cpe"]
        result = merge.merge([self.sbom1, self.sbom2])
        # Both components are now value-equal → the duplicate must appear exactly once.
        self.assertEqual(result["components"].count(self.component), 1)

    def test_coordinates_decisive_when_no_safe_keys_shared_different_coords(self) -> None:
        # When no safe key is present, different coordinates → different components.
        del self.sbom1["components"][0]["purl"]
        del self.sbom1["components"][0]["swid"]
        del self.sbom1["components"][0]["cpe"]
        del self.component["purl"]
        del self.component["swid"]
        del self.component["cpe"]
        self.component["version"] = "2.0.0"
        result = merge.merge([self.sbom1, self.sbom2])
        # Different version → treated as a distinct component → must be present in the result.
        self.assertIn(self.component, result["components"])


if __name__ == "__main__":
    unittest.main()
