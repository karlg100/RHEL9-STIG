"""Check pipeline event boundaries and reject ambiguous YAML mappings.

Run with Python and PyYAML: python -m unittest discover -s tests -p test_pipeline_workflows.py
These source/event fixtures do not execute GitHub Actions or cloud operations.
"""
from fnmatch import fnmatchcase
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class UniqueKeyLoader(yaml.BaseLoader):
    """Keep GitHub's `on` key as a string and reject duplicate mapping keys."""


def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"duplicate key: {key}", key_node.start_mark,
            )
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping
)


def read_workflow(name):
    source = ROOT / ".github" / "workflows" / f"{name}_pipeline_validation.yml"
    return yaml.load(source.read_text(), Loader=UniqueKeyLoader)


def accepts_event(workflow, event, branch, changed_path="tasks/example.yml"):
    """Evaluate the trigger subset used by these two workflows."""
    triggers = workflow["on"]
    if event not in triggers:
        return False
    if event == "workflow_dispatch":
        return True
    if event != "push":
        raise AssertionError(f"unexpected trigger in test input: {event}")
    config = triggers[event]
    return (
        any(fnmatchcase(branch, pattern) for pattern in config["branches"])
        and any(fnmatchcase(changed_path, pattern) for pattern in config["paths"])
    )


class PipelineWorkflows(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        with self.assertRaisesRegex(yaml.constructor.ConstructorError, "duplicate key"):
            yaml.load("on:\n  workflow_dispatch:\n  workflow_dispatch:\n", Loader=UniqueKeyLoader)

    def test_privileged_jobs_accept_only_repository_events(self):
        for name in ("devel", "main"):
            with self.subTest(workflow=name):
                workflow = read_workflow(name)
                self.assertEqual(set(workflow["on"]), {"push", "workflow_dispatch"})
                for event in ("pull_request", "pull_request_target"):
                    # Both same-repository and fork pull requests use these event types.
                    self.assertFalse(accepts_event(workflow, event, name))
                self.assertTrue(accepts_event(workflow, "workflow_dispatch", name))

    def test_checkout_uses_triggering_repository_revision(self):
        for name in ("devel", "main"):
            with self.subTest(workflow=name):
                steps = read_workflow(name)["jobs"]["playbook-test"]["steps"]
                own_checkout = [
                    step for step in steps
                    if step.get("uses", "").startswith("actions/checkout@")
                    and "repository" not in step.get("with", {})
                ]
                self.assertEqual(len(own_checkout), 1)
                self.assertEqual(own_checkout[0]["with"]["ref"], "${{ github.sha }}")

    def test_push_branch_and_path_filters(self):
        cases = {
            "devel": {"devel": True, "benchmark_v2": True, "main": False, "topic": False},
            "main": {"main": True, "latest": True, "devel": False, "topic": False},
        }
        for name, branches in cases.items():
            workflow = read_workflow(name)
            for branch, expected in branches.items():
                with self.subTest(workflow=name, branch=branch):
                    self.assertEqual(accepts_event(workflow, "push", branch), expected)
            self.assertFalse(accepts_event(workflow, "push", name, "README.md"))
            for extension in ("yml", "sh", "j2", "ps1", "cfg"):
                self.assertTrue(accepts_event(workflow, "push", name, f"tasks/example.{extension}"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
