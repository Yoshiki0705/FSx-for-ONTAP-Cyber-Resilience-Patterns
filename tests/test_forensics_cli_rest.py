"""cli_rest: an ONTAP CLI line becomes the private-CLI passthrough call the driver sends."""
from __future__ import annotations

from benchmarks.forensics import cli_rest
from benchmarks.forensics import ops_forensics as fops


def test_audit_create_sends_events_as_an_array_and_the_other_options_as_values() -> None:
    op = fops.audit_create("fsxsvm03", "/p6f_audit")[0]
    method, path, body, query = cli_rest.to_rest(op.command or "")
    assert (method, path, query) == ("POST", "vserver/audit", None)
    assert body is not None and body["events"] == ["file-ops"]
    assert body["vserver"] == "fsxsvm03" and body["destination"] == "/p6f_audit" and isinstance(body["rotate_limit"], str)


def test_a_comma_list_becomes_several_items_and_a_single_value_option_stays_a_string() -> None:
    _words, opts = cli_rest.parse("vserver audit create -vserver s -events file-ops,cifs-logon-logoff -format xml")
    assert opts["events"] == ["file-ops", "cifs-logon-logoff"] and opts["format"] == "xml"


def test_the_sacl_apply_to_is_an_array_and_the_rights_a_value() -> None:
    from benchmarks.forensics import ops_forensics as fops  # noqa: PLC0415
    op = fops.sacl_apply("p6f_svm1", "p6f_sd1", "p6f_policy1", "/p6f_ntfs1")[1]
    _words, opts = cli_rest.parse(op.command)
    assert opts["apply_to"] == ["this-folder", "sub-folders", "files"] and opts["rights"] == "full-control"



def test_ntfs_sd_is_a_list_in_policy_task_add_only() -> None:
    from benchmarks.forensics import ops_forensics as fops  # noqa: PLC0415
    ops = fops.sacl_apply("p6f_svm1", "p6f_sd1", "p6f_policy1", "/p6f_ntfs1")
    assert cli_rest.parse(ops[0].command)[1]["ntfs_sd"] == "p6f_sd1"
    assert cli_rest.parse(ops[1].command)[1]["ntfs_sd"] == "p6f_sd1"
    assert cli_rest.parse(ops[3].command)[1]["ntfs_sd"] == ["p6f_sd1"]
