"""Shared helpers for tests that read CloudFormation templates.

``load_template`` keeps the name of each intrinsic function: ``!Ref X`` loads as
``{"Ref": "X"}`` and ``!Select [1, ...]`` as ``{"Select": [1, ...]}``. The loaders in
older test modules drop the name, which makes ``!Equals`` and ``!Not`` look alike.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class _Loader(yaml.SafeLoader):
    """Reads CloudFormation YAML; each short-form tag becomes a one-key dict."""


def _construct(loader: yaml.Loader, suffix: str, node: yaml.Node) -> object:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _construct)


def load_template(path: Path) -> dict:
    """Load a CloudFormation (or SAM) template."""
    with open(path) as handle:
        return yaml.load(handle, Loader=_Loader)  # noqa: S506


def template_parameters(path: Path) -> dict[str, dict]:
    """Return the ``Parameters`` section of a template."""
    return load_template(path).get("Parameters", {})


def all_templates() -> list[Path]:
    """The three template globs that ``make lint`` reads."""
    found = [
        *ROOT.glob("templates/*.yaml"),
        *ROOT.glob("solutions/*/template.yaml"),
        *ROOT.glob("shared/templates/*.yaml"),
    ]
    return sorted(found)


def required_parameters(parameters: dict[str, dict]) -> set[str]:
    """Parameters that have no ``Default``: a value must be supplied."""
    return {name for name, spec in parameters.items() if "Default" not in spec}


def find_refs(node: object, name: str) -> bool:
    """True when ``{"Ref": name}`` (or a ``!Sub`` / ``!GetAtt`` mention of it) occurs under ``node``."""
    if isinstance(node, dict):
        if node.get("Ref") == name:
            return True
        return any(find_refs(value, name) for value in node.values())
    if isinstance(node, list):
        return any(find_refs(item, name) for item in node)
    if isinstance(node, str):
        return f"${{{name}}}" in node
    return False
