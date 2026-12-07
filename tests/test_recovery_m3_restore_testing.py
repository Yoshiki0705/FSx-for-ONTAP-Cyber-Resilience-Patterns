

def test_a_later_series_has_its_own_names_and_files() -> None:
    import json as _json  # noqa: PLC0415
    import os as _os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import sys as _sys  # noqa: PLC0415
    code = ("import json; from benchmarks.recovery import m3_restore_testing as m; "
            "print(json.dumps([m.KEY, m.GIB, m.VOL, m.plan_name(1), m.selection_name(1), m.M3.STATE_FILE, m.M3.MANIFEST_FILE]))")
    def names(series: str | None) -> list:
        env = {k: v for k, v in _os.environ.items() if k != "P5_M3_SERIES"} | ({"P5_M3_SERIES": series} if series else {}) | {"P5_M3_MID": "p5-m3-20261120"}
        return _json.loads(subprocess.run([_sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout)
    assert names(None) == ["g1", 1, "p5m_m3_g1_v1", "p5m3_20261120_r1", "p5m3_20261120_sel1", "state-m3.json", "teardown-manifest-m3.jsonl"]
    assert names("g50") == ["g50", 50, "p5m_m3_g50_v1", "p5m3_20261120_g50_r1", "p5m3_20261120_g50_sel1", "state-m3-g50.json", "teardown-manifest-m3-g50.jsonl"]
