import os
import stat

import pytest

from vulnpipe.safety import (
    AuditLog, ParseError, ScopeError, VulnPipeError, clean_operator_name, in_scope, parse_targets,
    safe_xml_fromstring, sanitize_text, secure_mkdir, write_private,
)


def test_private_ranges_accepted_and_normalised():
    assert parse_targets(["192.168.1.5", "10.0.0.0/30", "192.168.1.5"]) == ["192.168.1.5", "10.0.0.0/30"]
    assert parse_targets(["127.0.0.1"]) == ["127.0.0.1"]


@pytest.mark.parametrize(
    "bad",
    ["8.8.8.8", "1.1.1.0/24", "example.com", "-oN /tmp/x", "--script=evil", "192.168.1.1; rm -rf /",
     "192.168.1.1 -p-", "$(id)", "", "0.0.0.0", "0.0.0.0/0", "169.254.169.254", "224.0.0.1",
     "255.255.255.255", "10.0.0.0/8x", "A" * 100],
)
def test_bad_targets_rejected(bad):
    with pytest.raises(ScopeError):
        parse_targets([bad])


def test_public_needs_explicit_flag():
    assert parse_targets(["8.8.8.8"], allow_public=True) == ["8.8.8.8"]
    with pytest.raises(ScopeError):
        parse_targets(["169.254.1.1"], allow_public=True)  # still blocked


def test_max_hosts_enforced():
    with pytest.raises(ScopeError):
        parse_targets(["10.0.0.0/16"])
    assert parse_targets(["10.0.0.0/24"])  # 256 allowed
    with pytest.raises(ScopeError):
        parse_targets(["10.0.0.0/24", "10.0.1.0/24"])  # sum exceeds
    with pytest.raises(ScopeError):
        parse_targets([])


def test_in_scope():
    assert in_scope("192.168.1.9", ["192.168.1.0/24"])
    assert not in_scope("192.168.2.9", ["192.168.1.0/24"])
    assert not in_scope("not-an-ip", ["192.168.1.0/24"])


def test_operator_required():
    assert clean_operator_name("Jane Doe") == "Jane Doe"
    for bad in ("", " ", None, "x"):
        with pytest.raises(ScopeError):
            clean_operator_name(bad)


def test_sanitize_strips_control_and_bidi_and_caps_length():
    s = sanitize_text("a\x00b\x1b[31mc\u202Edef\u200b", 100)
    assert "\x00" not in s and "\x1b" not in s and "\u202e" not in s and "\u200b" not in s
    assert len(sanitize_text("x" * 5000, 50)) == 50
    assert sanitize_text(None) == ""


def test_xml_rejects_dtd_entities_and_utf16():
    with pytest.raises(ParseError):
        safe_xml_fromstring('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    with pytest.raises(ParseError):
        safe_xml_fromstring("<!doctype html><x/>")
    with pytest.raises(ParseError):
        safe_xml_fromstring("<x/>".encode("utf-16"))
    with pytest.raises(ParseError):
        safe_xml_fromstring("<x><unclosed></x>")
    assert safe_xml_fromstring("<x/>").tag == "x"


def test_write_private_mode_and_symlink_refusal(tmp_path):
    p = write_private(tmp_path / "f.txt", "hi")
    assert p.read_text() == "hi"
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    target = tmp_path / "victim"
    target.write_text("keep")
    link = tmp_path / "link"
    try:
        link.symlink_to(target)
    except OSError:
        if os.name == "nt":
            return
        raise
    with pytest.raises(VulnPipeError):
        write_private(link, "overwrite")
    assert target.read_text() == "keep"


def test_secure_mkdir_mode_and_symlink(tmp_path):
    d = secure_mkdir(tmp_path / "a" / "b")
    assert d.is_dir()
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    link = tmp_path / "ln"
    try:
        link.symlink_to(d)
    except OSError:
        if os.name == "nt":
            return
        raise
    with pytest.raises(VulnPipeError):
        secure_mkdir(link)


def test_audit_log_never_stores_secrets(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    log.record("x", password="hunter2", token="t", user="bob")
    text = (tmp_path / "audit.log").read_text()
    assert "hunter2" not in text and '"token"' not in text and "bob" in text
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(tmp_path / "audit.log").st_mode) == 0o600
