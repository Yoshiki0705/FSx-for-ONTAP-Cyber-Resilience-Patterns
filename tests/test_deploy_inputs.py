"""Every required template parameter has a value on every deployment path.

A CloudFormation parameter without a ``Default`` must be given a value, or the stack
is not created ("Parameters: [...] must have values"). The values come from two places
in this repository: the ``aws cloudformation deploy`` commands in the Makefile, and the
parameter files (``parameters/*.json`` and ``cfn-params/*.json``).

Nothing here lists parameter names. The required set is read from each template at run
time, the Makefile is expanded with ``make -n`` (so what is checked is what ``make``
would run, with its variable references resolved), and a parameter file is matched to
its template from its own keys.

* ``make -n <target>`` is run for each Makefile target that calls
  ``aws cloudformation deploy``. Nothing is executed and no AWS call is made.
* Each Make variable that feeds a required parameter is found from the expanded command
  and then emptied in turn; the pre-flight target must fail and name it.
* A required parameter with an ``AllowedPattern`` (the secret ARN) is checked by the
  pre-flight with the template's own pattern, so a malformed value stops before any AWS call.
* A parameter file gives a non-empty value for every required parameter of its
  template, names no parameter the template does not declare, and holds no value
  outside the template's ``AllowedPattern``.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.cfn_helpers import ROOT, all_templates, required_parameters, template_parameters

MAKEFILE = ROOT / "Makefile"
PREFLIGHT_TARGET = "check-deploy-existing-inputs"
_SENTINEL = re.compile(r"^__([A-Z][A-Z0-9_]*)__$")

pytestmark = pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")


# ---------------------------------------------------------------------------
# Reading the Makefile
# ---------------------------------------------------------------------------
def _makefile_variables(text: str) -> dict[str, str]:
    """Variables the Makefile defines at the start of a line, with their right-hand side."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?=|:=|::=|\+=|=)\s*(.*)$", line)
        if match:
            found[match.group(1)] = match.group(2)
    return found


def _target_block(text: str, target: str) -> tuple[str, list[str]]:
    """Return (prerequisite text, recipe lines) of a target."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if re.match(rf"^{re.escape(target)}:(?!=)", line))
    prerequisites = re.sub(r"##.*$", "", lines[start].split(":", 1)[1]).strip()
    recipe: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("\t") or not line.strip():
            recipe.append(line)
        else:
            break
    return prerequisites, recipe


def targets_that_deploy_stacks(text: str) -> list[str]:
    """Makefile targets whose recipe calls ``aws cloudformation deploy``."""
    found = []
    for line in text.splitlines():
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*):(?!=)", line)
        if match and "aws cloudformation deploy" in "\n".join(_target_block(text, match.group(1))[1]):
            found.append(match.group(1))
    return found


def variables_to_set(text: str, target: str) -> list[str]:
    """Make variables the target (and its prerequisites) read that have no literal default.

    A variable with no definition, or one whose definition runs a shell command, gets a
    sentinel value, so the expanded command shows which Make variable feeds which
    parameter. A variable with a literal default (``ENV ?= dev``) keeps it.
    """
    defined = _makefile_variables(text)
    seen: set[str] = set()
    names: set[str] = set()

    def visit(name: str) -> None:
        if name in seen or not re.search(rf"^{re.escape(name)}:(?!=)", text, re.MULTILINE):
            return
        seen.add(name)
        prerequisites, recipe = _target_block(text, name)
        names.update(re.findall(r"\$\(([A-Z][A-Z0-9_]*)\)", "\n".join(recipe)))
        for prerequisite in prerequisites.split():
            visit(prerequisite)

    visit(target)
    return sorted(n for n in names if n not in defined or "$(shell" in defined[n])


def run_make(makefile: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run make with none of the variables the Makefile reads taken from the caller's environment.

    A developer who has run ``source .env`` has PROJECT_NAME, FSX_ADMIN_SECRET_ARN and the rest
    exported; Make would read them and the result would depend on that shell.
    """
    read = set(re.findall(r"\$\(([A-Z][A-Z0-9_]*)\)", makefile.read_text()))
    env = {k: v for k, v in os.environ.items() if k not in read}
    return subprocess.run(  # noqa: S603
        ["make", "-f", str(makefile), *args],  # noqa: S607
        cwd=makefile.parent,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def sentinels(names: list[str]) -> list[str]:
    return [f"{name}=__{name}__" for name in names]


def deploy_commands(makefile: Path, target: str, names: list[str]) -> list[dict[str, list[str]]]:
    """Expand ``make -n target`` and return the options of each ``aws cloudformation deploy``."""
    result = run_make(makefile, "-n", target, *sentinels(names))
    assert result.returncode == 0, result.stderr
    commands = []
    for line in result.stdout.replace("\\\n", " ").splitlines():
        if "aws cloudformation deploy" not in line:
            continue
        tokens = shlex.split(line)
        options: dict[str, list[str]] = {}
        flag = None
        for token in tokens[tokens.index("deploy") + 1 :]:
            if token.startswith("--"):
                flag = token
                options[flag] = []
            elif flag:
                options[flag].append(token)
        commands.append(options)
    return commands


def provided_parameters(options: dict[str, list[str]], base: Path) -> dict[str, str]:
    """Parameter name -> value given by ``--parameter-overrides`` (inline and ``file://``)."""
    given: dict[str, str] = {}
    for token in options.get("--parameter-overrides", []):
        if token.startswith("file://"):
            given.update(read_parameter_file(base / token[len("file://") :]))
        elif "=" in token:
            key, value = token.split("=", 1)
            given[key] = value
    return given


def read_parameter_file(path: Path) -> dict[str, str]:
    """Read ``[{"ParameterKey": ..., "ParameterValue": ...}]`` or ``["Key=Value"]``."""
    entries = json.loads(path.read_text())
    values: dict[str, str] = {}
    for entry in entries:
        if isinstance(entry, str):
            key, value = entry.split("=", 1)
        else:
            key, value = entry["ParameterKey"], entry["ParameterValue"]
        values[key] = value
    return values


def check_command(options: dict[str, list[str]], base: Path) -> tuple[str, list[str], list[str]]:
    """Return (template name, required parameters without a value, keys the template lacks)."""
    template = base / options["--template-file"][0]
    declared = template_parameters(template)
    given = provided_parameters(options, base)
    missing = sorted(name for name in required_parameters(declared) if not given.get(name))
    unknown = sorted(set(given) - set(declared))
    return template.name, missing, unknown


# ---------------------------------------------------------------------------
# Makefile targets
# ---------------------------------------------------------------------------
DEPLOY_TARGETS = targets_that_deploy_stacks(MAKEFILE.read_text())


def test_the_makefile_has_deploy_targets_to_check() -> None:
    # Guards the parametrized tests below against a parser that finds nothing.
    assert DEPLOY_TARGETS


@pytest.mark.parametrize("target", DEPLOY_TARGETS)
def test_every_stack_a_target_deploys_gets_its_required_parameters(target: str) -> None:
    names = variables_to_set(MAKEFILE.read_text(), target)
    commands = deploy_commands(MAKEFILE, target, names)
    assert commands, f"make -n {target} printed no aws cloudformation deploy command"
    for options in commands:
        template, missing, unknown = check_command(options, ROOT)
        assert missing == [], f"`make {target}` gives {template} no value for {missing}"
        assert unknown == [], f"`make {target}` passes {unknown}, which {template} does not declare"


def test_the_check_reports_the_original_event_driven_call(tmp_path: Path) -> None:
    """The check is not vacuous: the call that `make deploy-existing` made before the fix fails it."""
    (tmp_path / "templates").symlink_to(ROOT / "templates")
    makefile = tmp_path / "Makefile"
    makefile.write_text(
        "old:\n"
        "\taws cloudformation deploy --template-file templates/event-driven.yaml --stack-name s \\\n"
        "\t\t--parameter-overrides ProjectName=p Environment=dev NotificationEmail=\n"
    )
    (options,) = deploy_commands(makefile, "old", [])
    template, missing, unknown = check_command(options, tmp_path)
    expected = required_parameters(template_parameters(ROOT / "templates" / template)) - {"ProjectName", "Environment"}
    assert expected, "event-driven.yaml no longer has a required parameter; pick another template"
    assert missing == sorted(expected)
    assert unknown == []


# ---------------------------------------------------------------------------
# The pre-flight target of `make deploy-existing`
# ---------------------------------------------------------------------------
def _feeders(target: str) -> list[tuple[Path, str, str]]:
    """(template, required parameter, Make variable that feeds it); the variable is found from the sentinel."""
    text = MAKEFILE.read_text()
    names = variables_to_set(text, target)
    found: list[tuple[Path, str, str]] = []
    for options in deploy_commands(MAKEFILE, target, names):
        template = ROOT / options["--template-file"][0]
        given = provided_parameters(options, ROOT)
        for parameter in sorted(required_parameters(template_parameters(template))):
            match = _SENTINEL.match(given.get(parameter, ""))
            if match:
                found.append((template, parameter, match.group(1)))
    return found


def _required_variables(target: str) -> dict[str, str]:
    """Required template parameter -> the Make variable that feeds it (found from the sentinel)."""
    return {f"{template.name}:{parameter}": variable for template, parameter, variable in _feeders(target)}


def _allowed_pattern(template: Path, parameter: str) -> str | None:
    return template_parameters(template)[parameter].get("AllowedPattern")


def _value_the_pattern_accepts(parameter: str, pattern: str) -> str:
    """A value for ``parameter`` that ``pattern`` accepts, taken from the repository's own parameter files."""
    for path in PARAMETER_FILES:
        value = read_parameter_file(path).get(parameter, "")
        if re.fullmatch(pattern, value):
            return value
    pytest.fail(f"no parameter file holds a {parameter} value that matches {pattern}")


def pre_flight_values(target: str) -> dict[str, str]:
    """A value for every variable the target reads, such that the pre-flight passes.

    A variable gets its sentinel. A variable that feeds a parameter with an ``AllowedPattern`` the
    sentinel does not satisfy (a secret ARN) gets a value from a parameter file instead.
    """
    values = {name: f"__{name}__" for name in variables_to_set(MAKEFILE.read_text(), target)}
    for template, parameter, variable in _feeders(target):
        pattern = _allowed_pattern(template, parameter)
        if pattern and not re.fullmatch(pattern, values[variable]):
            values[variable] = _value_the_pattern_accepts(parameter, pattern)
    # The CA bundle check reads lambda-packages/manifest.json. CI builds one without a bundle
    # before pytest runs, so point the pre-flight at a manifest that does not exist: the check
    # then only warns, and these tests do not depend on what the working tree holds.
    values.setdefault("LAMBDA_MANIFEST", "/nonexistent/lambda-packages/manifest.json")
    return values


def _arguments(values: dict[str, str], **overrides: str) -> list[str]:
    return [f"{name}={overrides.get(name, value)}" for name, value in values.items()]


def test_deploy_existing_runs_a_pre_flight_target_first() -> None:
    prerequisites, _ = _target_block(MAKEFILE.read_text(), "deploy-existing")
    order = prerequisites.split()
    assert PREFLIGHT_TARGET in order
    assert order.index(PREFLIGHT_TARGET) < order.index("lint"), "the pre-flight must fail before the slower lint"


def test_the_variables_feeding_required_parameters_are_found() -> None:
    assert _required_variables("deploy-existing"), "no required parameter is fed by a Make variable"


def test_pre_flight_passes_when_every_variable_is_set() -> None:
    result = run_make(MAKEFILE, PREFLIGHT_TARGET, *_arguments(pre_flight_values("deploy-existing")))
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("variable", sorted(set(_required_variables("deploy-existing").values())))
def test_pre_flight_fails_and_names_an_empty_variable(variable: str) -> None:
    arguments = _arguments(pre_flight_values("deploy-existing"), **{variable: ""})
    result = run_make(MAKEFILE, PREFLIGHT_TARGET, *arguments)
    assert result.returncode != 0, f"{variable} is empty and the pre-flight still passed"
    assert variable in result.stderr, result.stderr


# ---------------------------------------------------------------------------
# A required parameter with an AllowedPattern: the pre-flight applies the template's own rule
# ---------------------------------------------------------------------------
PATTERNED = [
    (template, parameter, variable)
    for template, parameter, variable in _feeders("deploy-existing")
    if _allowed_pattern(template, parameter)
]
PATTERNED_IDS = [f"{t.name}:{p}" for t, p, _ in PATTERNED]


def test_a_required_parameter_with_an_allowed_pattern_is_fed_by_deploy_existing() -> None:
    """event-driven.yaml requires the ARN of one secret (FsxAdminSecretArn); the target must feed it."""
    assert "FsxAdminSecretArn" in [parameter for _, parameter, _ in PATTERNED]


@pytest.mark.parametrize(("template", "parameter", "variable"), PATTERNED, ids=PATTERNED_IDS)
def test_the_pre_flight_pattern_is_the_templates_allowed_pattern(template: Path, parameter: str, variable: str) -> None:
    """``<VARIABLE>_PATTERN`` in the Makefile equals the template's ``AllowedPattern`` (``$$`` is one ``$``)."""
    defined = _makefile_variables(MAKEFILE.read_text())
    assert f"{variable}_PATTERN" in defined, f"the Makefile has no {variable}_PATTERN for {parameter}"
    assert defined[f"{variable}_PATTERN"].replace("$$", "$") == _allowed_pattern(template, parameter)


# The ARNs a template with this pattern refuses. Each is also checked against the pattern itself, so
# this list cannot claim that the template refuses a value it accepts.
REFUSED_SECRET_ARNS = {
    "a wildcard": "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin-*",
    "no six-character suffix": "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin",
    "a secret name, not an ARN": "fsxn-cyber-resilience-fsxadmin",
    "the placeholder of env.example": "<fsxadmin-secret-arn>",
}
# Names that are not <ProjectName>-fsxadmin: the template reads whichever secret it is given.
ACCEPTED_SECRET_ARNS = {
    "a name that does not start with the project name": (
        "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:prod/tokyo/ontap-admin-AbCdEf"
    ),
    "the default project name": (
        "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin-AbCdEf"
    ),
    "another partition": "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:fsx-admin-a1B2c3",
}
SECRET_ARN = ("event-driven.yaml", "FsxAdminSecretArn")


def _secret_arn_feeder() -> tuple[Path, str]:
    template, _, variable = next(f for f in _feeders("deploy-existing") if (f[0].name, f[1]) == SECRET_ARN)
    return template, variable


@pytest.mark.parametrize("reason", sorted(REFUSED_SECRET_ARNS))
def test_pre_flight_refuses_a_secret_arn_the_template_refuses(reason: str) -> None:
    template, variable = _secret_arn_feeder()
    value = REFUSED_SECRET_ARNS[reason]
    assert not re.fullmatch(_allowed_pattern(template, SECRET_ARN[1]) or "", value), f"the template accepts {value}"
    result = run_make(MAKEFILE, PREFLIGHT_TARGET, *_arguments(pre_flight_values("deploy-existing"), **{variable: value}))
    assert result.returncode != 0, f"the pre-flight passed {reason}: {value}"
    assert variable in result.stderr, result.stderr


@pytest.mark.parametrize("reason", sorted(ACCEPTED_SECRET_ARNS))
def test_pre_flight_accepts_any_secret_name_the_template_accepts(reason: str) -> None:
    """The secret's name is free: ``<ProjectName>-fsxadmin`` is a suggestion, not a rule the target checks."""
    template, variable = _secret_arn_feeder()
    value = ACCEPTED_SECRET_ARNS[reason]
    assert re.fullmatch(_allowed_pattern(template, SECRET_ARN[1]) or "", value), f"the template refuses {value}"
    arguments = _arguments(pre_flight_values("deploy-existing"), **{variable: value, "PROJECT_NAME": "other-project"})
    result = run_make(MAKEFILE, PREFLIGHT_TARGET, *arguments)
    assert result.returncode == 0, result.stderr


def test_the_pre_flight_does_not_call_aws() -> None:
    _, recipe = _target_block(MAKEFILE.read_text(), PREFLIGHT_TARGET)
    assert not re.search(r"\baws\b", "\n".join(recipe)), "the pre-flight must run before any AWS call and make none"


def test_env_example_documents_each_variable_the_pre_flight_reads() -> None:
    text = MAKEFILE.read_text()
    names = variables_to_set(text, "deploy-existing")
    example = (ROOT / "env.example").read_text()
    undocumented = [n for n in names if not re.search(rf"^#?\s*export {n}=", example, re.MULTILINE)]
    assert undocumented == [], f"env.example does not mention {undocumented}"


# ---------------------------------------------------------------------------
# Parameter files
# ---------------------------------------------------------------------------
PARAMETER_FILES = sorted([*ROOT.glob("parameters/*.json"), *ROOT.glob("cfn-params/*.json")])


def template_for(path: Path) -> tuple[Path | None, list[Path]]:
    """Find the template a parameter file belongs to from its keys and its name.

    Candidates are the templates that declare every key in the file. When several do,
    the one whose file stem is the longest prefix of the parameter file's name wins
    (``scanning-ha.example.json`` -> ``scanning-ha.yaml``, not ``scanning.yaml``).
    """
    keys = set(read_parameter_file(path))
    candidates = [t for t in all_templates() if keys <= set(template_parameters(t))]
    if len(candidates) > 1:
        stem = path.name.split(".")[0]
        prefixed = [t for t in candidates if stem.startswith(t.stem)]
        if prefixed:
            longest = max(len(t.stem) for t in prefixed)
            candidates = [t for t in prefixed if len(t.stem) == longest]
    return (candidates[0] if len(candidates) == 1 else None), candidates


def test_there_are_parameter_files_to_check() -> None:
    assert PARAMETER_FILES


@pytest.mark.parametrize("path", PARAMETER_FILES, ids=[p.relative_to(ROOT).as_posix() for p in PARAMETER_FILES])
def test_a_parameter_file_gives_every_required_parameter_a_value(path: Path) -> None:
    template, candidates = template_for(path)
    assert template is not None, (
        f"{path.name} matches {[c.name for c in candidates]}: no unique template declares all its keys"
    )
    given = read_parameter_file(path)
    missing = sorted(name for name in required_parameters(template_parameters(template)) if not given.get(name))
    assert missing == [], f"{path.relative_to(ROOT)} gives {template.name} no value for {missing}"


@pytest.mark.parametrize("path", PARAMETER_FILES, ids=[p.relative_to(ROOT).as_posix() for p in PARAMETER_FILES])
def test_a_parameter_file_value_satisfies_the_templates_allowed_pattern(path: Path) -> None:
    """CloudFormation refuses a value outside ``AllowedPattern``, so a file that holds one cannot be deployed as it is.

    A placeholder is fine when it has the right shape (``...:secret:REPLACE_WITH_FSXADMIN_SECRET_NAME-AbCdEf``).
    """
    template, _ = template_for(path)
    assert template is not None
    declared = template_parameters(template)
    refused = {
        key: value
        for key, value in read_parameter_file(path).items()
        if value and declared[key].get("AllowedPattern") and not re.fullmatch(declared[key]["AllowedPattern"], value)
    }
    assert refused == {}, f"{path.relative_to(ROOT)}: {template.name} refuses {refused}"


def _builds_a_prefixed_key(path: Path) -> bool:
    template, _ = template_for(path)
    return template is not None and "LambdaArtifactPrefix" in template_parameters(template)


PREFIXED_KEY_FILES = [p for p in PARAMETER_FILES if _builds_a_prefixed_key(p)]


def test_some_parameter_file_feeds_a_prefixed_s3_key() -> None:
    assert PREFIXED_KEY_FILES


@pytest.mark.parametrize("path", PREFIXED_KEY_FILES, ids=[p.relative_to(ROOT).as_posix() for p in PREFIXED_KEY_FILES])
def test_a_lambda_s3_key_is_a_zip_name_not_a_path(path: Path) -> None:
    """The template builds <prefix>/<key>, and package-lambdas.sh writes bare zip names to the manifest."""
    paths = {k: v for k, v in read_parameter_file(path).items() if k.endswith("S3Key") and "/" in v}
    assert paths == {}, f"{path.relative_to(ROOT)}: {paths} would be read at <LambdaArtifactPrefix>/<value>"


EXISTING_ENVIRONMENT_FILES = [p for p in PARAMETER_FILES if "existing" in p.name]


def test_existing_environment_files_exist() -> None:
    assert EXISTING_ENVIRONMENT_FILES


@pytest.mark.parametrize("path", EXISTING_ENVIRONMENT_FILES, ids=[p.name for p in EXISTING_ENVIRONMENT_FILES])
def test_an_existing_environment_file_passes_the_same_placeholder_as_make_for_a_secret(path: Path) -> None:
    """A NoEcho value in a file for an existing environment is the placeholder the Make target passes.

    The file must not ask the reader to type a real secret (the text used to be
    REPLACE_WITH_ACTUAL_PASSWORD), and the placeholder must satisfy the template's own length rule.
    """
    template, _ = template_for(path)
    assert template is not None
    declared = template_parameters(template)
    text = MAKEFILE.read_text()
    from_make: dict[str, str] = {}
    for target in DEPLOY_TARGETS:
        for options in deploy_commands(MAKEFILE, target, variables_to_set(text, target)):
            if options["--template-file"][0].endswith(template.name):
                from_make.update(provided_parameters(options, ROOT))
    for key, value in read_parameter_file(path).items():
        if not declared[key].get("NoEcho"):
            continue
        assert from_make.get(key) == value, (
            f"{path.relative_to(ROOT)}: {key} differs from the placeholder `make` passes ({from_make.get(key)!r})"
        )
        assert declared[key].get("MinLength", 0) <= len(value) <= declared[key].get("MaxLength", len(value))
        assert not re.search(r"REPLACE|ACTUAL|YOUR|CHANGE", value, re.IGNORECASE), (
            f"{key} placeholder reads like a request for a real secret"
        )


def test_deploy_storage_existing_refuses_a_new_file_system() -> None:
    """The placeholder password must never reach a file system that is created.

    With USE_EXISTING_FSX=false the target would create one with a password anybody can read in the Makefile.
    """
    result = run_make(MAKEFILE, "deploy-storage-existing", "USE_EXISTING_FSX=false")
    assert result.returncode != 0
    assert "USE_EXISTING_FSX" in result.stderr, result.stderr
