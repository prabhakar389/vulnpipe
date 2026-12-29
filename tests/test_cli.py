import os
import stat
import sys

import pytest

from vulnpipe.cli import main


def test_demo_runs_and_writes_private_files(tmp_path, capsys):
    code = main(["demo", "--out-dir", str(tmp_path)])
    assert code == 0
    run_dir = next(tmp_path.iterdir())
    for name in ("report.html", "report.md", "findings.json", "audit.log"):
        assert (run_dir / name).is_file()
        if os.name != "nt":
            assert stat.S_IMODE(os.stat(run_dir / name).st_mode) == 0o600
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(run_dir).st_mode) == 0o700
    assert "Grade:" in capsys.readouterr().out


def test_fail_on_exit_code(tmp_path):
    assert main(["demo", "--out-dir", str(tmp_path), "--fail-on", "critical"]) == 1
    assert main(["demo", "--out-dir", str(tmp_path), "--business-name", "X"]) == 0


def test_scan_requires_authorization_name(tmp_path):
    with pytest.raises(SystemExit):
        main(["scan", "192.168.56.0/24", "--out-dir", str(tmp_path)])  # argparse: --authorized-by missing
    assert main(["scan", "192.168.56.0/24", "--authorized-by", " ", "--yes", "--out-dir", str(tmp_path)]) == 2


@pytest.mark.parametrize("target", ["8.8.8.8", "example.com", "-oN", "10.0.0.0/8", "169.254.169.254"])
def test_scan_refuses_bad_scope_before_touching_anything(tmp_path, target, capsys):
    # '--' makes argparse hand option-looking strings to OUR validator instead of rejecting them itself
    assert main(["scan", "--authorized-by", "Jane", "--yes", "--out-dir", str(tmp_path), "--", target]) == 2
    assert not list(tmp_path.iterdir())  # no run folder, nothing scanned
    assert "Refused" in capsys.readouterr().err


def test_noninteractive_requires_yes(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert main(["scan", "192.168.56.0/24", "--authorized-by", "Jane", "--out-dir", str(tmp_path)]) == 2
    assert not list(tmp_path.iterdir())


def test_interactive_confirmation_must_be_exact(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    assert main(["scan", "192.168.56.0/24", "--authorized-by", "Jane", "--out-dir", str(tmp_path)]) == 2


def test_both_scanners_skipped_is_refused(tmp_path):
    assert main(["scan", "192.168.56.1", "--authorized-by", "Jane", "--yes", "--skip-nmap", "--skip-openvas",
                 "--out-dir", str(tmp_path)]) == 2


def test_scan_degrades_gracefully_when_openvas_fails(tmp_path, monkeypatch, capsys):
    from pathlib import Path
    import subprocess
    sample = (Path(__file__).resolve().parent.parent / "samples" / "nmap_sample.xml").read_bytes()

    def fake_runner(argv, timeout):
        Path(argv[argv.index("-oX") + 1]).write_bytes(sample)
        return subprocess.CompletedProcess(argv, 0, "", "")

    import vulnpipe.cli as cli
    orig = cli.run_nmap
    monkeypatch.setattr(cli, "run_nmap", lambda *a, **k: orig(*a, runner=fake_runner, **k))
    monkeypatch.delenv("GVM_USERNAME", raising=False)
    monkeypatch.delenv("GVM_PASSWORD", raising=False)
    code = main(["scan", "192.168.56.0/24", "--authorized-by", "Jane", "--yes", "--out-dir", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0 and "Warnings" in out and "OpenVAS did not complete" in out
    run_dir = next(tmp_path.iterdir())
    assert "incomplete" in (run_dir / "report.html").read_text()
    assert "openvas_failed" in (run_dir / "audit.log").read_text()


def test_strict_mode_aborts_on_scanner_failure(tmp_path, monkeypatch):
    import vulnpipe.cli as cli
    from vulnpipe.safety import ScanError

    def boom(*a, **k):
        raise ScanError("nmap missing")

    monkeypatch.setattr(cli, "run_nmap", boom)
    assert main(["scan", "192.168.56.1", "--authorized-by", "Jane", "--yes", "--strict", "--skip-openvas",
                 "--out-dir", str(tmp_path)]) == 3


def test_out_of_scope_results_are_discarded(tmp_path, capsys):
    from vulnpipe.cli import _build_from_files, build_parser, SAMPLES
    args = build_parser().parse_args(["report", "--out-dir", str(tmp_path)])
    _build_from_files(args, SAMPLES / "nmap_sample.xml", SAMPLES / "openvas_sample.xml", ["192.168.56.20/32"], "t")
    import json
    rep = json.loads((next(tmp_path.iterdir()) / "findings.json").read_text())
    assert [h["address"] for h in rep["hosts"]] == ["192.168.56.20"]
    assert any("outside the authorised scope" in n for n in rep["meta"]["notes"])


def test_report_command_rejects_missing_or_hostile_files(tmp_path):
    assert main(["report", "--out-dir", str(tmp_path)]) == 2
    assert main(["report", "--nmap-xml", str(tmp_path / "nope.xml"), "--out-dir", str(tmp_path)]) == 3
    bad = tmp_path / "evil.xml"
    bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>')
    assert main(["report", "--nmap-xml", str(bad), "--out-dir", str(tmp_path)]) == 3


def test_two_runs_in_the_same_second_do_not_collide(tmp_path):
    for _ in range(3):
        assert main(["demo", "--out-dir", str(tmp_path)]) == 0
    assert len(list(tmp_path.iterdir())) == 3


def test_failed_report_leaves_no_empty_run_folder(tmp_path):
    assert main(["report", "--nmap-xml", str(tmp_path / "nope.xml"), "--out-dir", str(tmp_path / "out")]) == 3
    assert not (tmp_path / "out").exists() or not list((tmp_path / "out").iterdir())


def test_empty_gvm_port_env_falls_back_to_default(monkeypatch):
    from vulnpipe.cli import build_parser

    monkeypatch.setenv("GVM_PORT", "")
    args = build_parser().parse_args(["scan", "192.168.56.1", "--authorized-by", "Jane", "--yes"])
    assert args.gvm_port == 9390
