"""ONTAP CLI lines sent through the REST private-CLI passthrough (the driver instance has no SSH).
The plan keeps an ONTAP CLI operation as ``ssh-cli`` data (``vserver audit create -vserver ... -destination ...``), so a
dry-run reads like the reference. The driver instance reaches the management endpoint over HTTPS only, so a run turns the same line
into ``/api/private/cli/<words>``: ``create`` is a POST, ``delete`` a DELETE (options as the query), ``show`` a GET, any other verb
(``enable``, ``rotate-log``, ``sacl add``) a POST to the path that includes the verb, with the options as the body.
``hypothesis`` until the first run: the mapping follows the passthrough rules of the ONTAP REST reference for commands that have
no native REST endpoint, and has not run on this file system. A refusal or a different shape is recorded as it is (``aws-error`` /
the ONTAP error code), never retried (it is a write).
"""
from __future__ import annotations

import json
import shlex
from typing import Any

from benchmarks.recovery import guards

CRUD = {"create": "POST", "modify": "PATCH", "delete": "DELETE", "show": "GET"}
# Options the private CLI passthrough takes as a JSON array even for one value ("Expecting \"events\" to be an array", the first FM1 run).
LIST_OPTIONS = frozenset({"events", "apply_to"})  # ONTAP takes these as arrays ("Expecting apply_to to be an array" on the first SACL)
# Options that are an array in one command only: ``-ntfs-sd`` is one value in ``ntfs create`` and ``sacl add``, a list in ``policy task add``.
LIST_OPTIONS_BY_COMMAND: dict[str, frozenset[str]] = {"vserver security file-directory policy task add": frozenset({"ntfs_sd"})}
def parse(command: str) -> tuple[list[str], dict[str, Any]]:
    """``(words, options)`` of a CLI line; an option without a value is ``True`` (``-instance``)."""
    tokens = shlex.split(command)
    words: list[str] = []
    i = 0
    while i < len(tokens) and not tokens[i].startswith("-"):
        words.append(tokens[i])
        i += 1
    opts: dict[str, Any] = {}
    lists = LIST_OPTIONS | LIST_OPTIONS_BY_COMMAND.get(" ".join(words), frozenset())
    while i < len(tokens):
        key = tokens[i].lstrip("-").replace("-", "_")
        if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
            opts[key] = tokens[i + 1].split(",") if key in lists else tokens[i + 1]
            i += 2
        else:
            opts[key] = True
            i += 1
    return words, opts
def to_rest(command: str) -> tuple[str, str, dict[str, Any] | None, dict[str, str] | None]:
    """``(method, cli_path, body, query)`` for ``RecoveryOntapClient.cli``; the path is under ``/api/private/cli/``.
    Raises:
        GuardError: If the line has no words.
    """
    words, opts = parse(command)
    if not words:
        raise guards.GuardError(f"not an ONTAP command: {command!r}")
    verb = words[-1]
    if verb in CRUD:
        method, path = CRUD[verb], "/".join(words[:-1])
        if verb == "show":
            query = {k: str(v) for k, v in opts.items() if k != "instance"}
            query["fields"] = "*" if opts.get("instance") else query.get("fields", "")
            return method, path, None, {k: v for k, v in query.items() if v}
        if verb == "create":
            return method, path, {k: v for k, v in opts.items()}, None
        if verb == "delete":
            return method, path, None, {k: str(v) for k, v in opts.items()}
        key = {k: str(v) for k, v in opts.items() if k == "vserver"}
        return method, path, {k: v for k, v in opts.items() if k != "vserver"}, key
    return "POST", "/".join(words), {k: v for k, v in opts.items()}, None
def run(client: Any, command: str) -> str:
    """Send ``command`` through ``client.cli`` and return the response as JSON text (what ``ops.execute`` hands back)."""
    method, path, body, query = to_rest(command)
    return json.dumps(client.cli(method, path, body, query), default=str)
