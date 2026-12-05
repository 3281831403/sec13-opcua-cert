"""Public smoke tests for the OPC UA certificate review."""

from __future__ import annotations

import hashlib

import pytest

from opcuacert import (
    MAX_CHAIN,
    MAX_SANS,
    STAGES,
    USAGES,
    build_thumbprint,
    check_application_uri,
    evaluate_trust,
    normalize_appuri,
    parse_certificate,
    profile,
    run_certificate_review,
    validate_chain,
)

DER = "3006020100020100"
LEAF = "|".join(
    (
        DER,
        "node-1",
        "ca-root",
        "urn:node-1:acme:pump",
        "digitalSignature+serverAuth",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "urn:node-1:acme:pump",
    )
)
ISSUER = "|".join(
    (
        "3006020101020101",
        "ca-root",
        "root-1",
        "urn:ca-1:acme:ca",
        "digitalSignature+keyEncipherment",
        "2020-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        "urn:ca-1:acme:ca",
    )
)
NOW = "2026-06-01T00:00:00Z"
TRUST = {"trusted": [], "rejected": []}


def _cert(subject="node-1", issuer="ca-root", appuri="urn:node-1:acme:pump",
          usage="digitalSignature+serverAuth", start="2026-01-01T00:00:00Z",
          end="2027-01-01T00:00:00Z", sans="urn:node-1:acme:pump"):
    return "|".join((DER, subject, issuer, appuri, usage, start, end, sans))


def _doc(**over):
    thumb = hashlib.sha1(bytes.fromhex(DER)).hexdigest()
    base = {
        "chain": [LEAF],
        "anchors": ["ca-root"],
        "now": NOW,
        "trust": {"trusted": [thumb], "rejected": []},
    }
    base.update(over)
    return base


def test_profile_and_uri_folding():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["usages"] == list(USAGES)
    assert front["max_chain"] == MAX_CHAIN
    assert front["max_sans"] == MAX_SANS
    assert front["thumbprint"] == "sha1"
    assert normalize_appuri("urn:node-1:acme:pump") == "urn:node-1:acme:pump"
    assert normalize_appuri("URN:Node-1:acme:pump") == "urn:node-1:acme:pump"
    assert normalize_appuri("urn:NODE-1:acme:pump") == "urn:node-1:acme:pump"
    assert normalize_appuri("urn:node-1:acme:pump:0007") == "urn:node-1:acme:pump:0007"
    with pytest.raises(ValueError):
        normalize_appuri("http:node-1:acme:pump")
    with pytest.raises(ValueError):
        normalize_appuri("urn::acme:pump")
    with pytest.raises(ValueError):
        normalize_appuri("urn:node-1:ACME:pump")
    with pytest.raises(ValueError):
        normalize_appuri("urn:node-1:acme:pump:00007")


def test_certificate_shape_and_thumbprint():
    cert = parse_certificate(LEAF)
    assert cert["subject"] == "node-1"
    assert cert["issuer"] == "ca-root"
    assert cert["appuri"] == "urn:node-1:acme:pump"
    assert cert["usage"] == ("digitalSignature", "serverAuth")
    assert cert["sans"] == ("urn:node-1:acme:pump",)
    assert build_thumbprint(DER) == hashlib.sha1(bytes.fromhex(DER)).hexdigest()
    assert len(build_thumbprint(DER)) == 40
    with pytest.raises(ValueError):
        parse_certificate(_cert(sans="urn:node-1:acme:pump,urn:node-1:acme:pump"))
    with pytest.raises(ValueError):
        parse_certificate(_cert(usage="digitalSignature+unknown"))
    with pytest.raises(ValueError):
        parse_certificate(_cert(usage="digitalSignature+digitalSignature"))
    with pytest.raises(ValueError):
        parse_certificate(_cert(start="2026-01-01T00:00:00"))
    with pytest.raises(ValueError):
        parse_certificate(_cert(subject="Node-1"))
    with pytest.raises(ValueError):
        parse_certificate("|".join((DER, "node-1", "ca-root", "urn:node-1:acme:pump")))


def test_application_uri_binding():
    cert = parse_certificate(LEAF)
    assert check_application_uri(cert)["state"] == "ok"
    upper = parse_certificate(_cert(sans="URN:Node-1:acme:pump"))
    assert check_application_uri(upper)["state"] == "ok"
    other = parse_certificate(_cert(sans="urn:node-1:acme:valve"))
    assert check_application_uri(other)["reason"] == "application_uri_missing"
    two = parse_certificate(_cert(sans="urn:node-1:acme:valve,urn:node-1:acme:pump"))
    assert check_application_uri(two)["state"] == "ok"
    with pytest.raises(ValueError):
        check_application_uri("cert")


def test_chain_window_and_linkage():
    leaf = parse_certificate(LEAF)
    issuer = parse_certificate(ISSUER)
    assert validate_chain([leaf], ["ca-root"], NOW)["state"] == "ok"
    assert validate_chain([leaf, issuer], ["root-1"], NOW)["state"] == "ok"
    assert validate_chain([leaf], ["ca-root"], "2027-01-01T00:00:00Z")["reason"] == "expired"
    assert validate_chain([leaf], ["ca-root"], "2025-12-31T23:59:59Z")["reason"] == (
        "not_yet_valid"
    )
    assert validate_chain([leaf, issuer], ["other-root"], NOW)["reason"] == "untrusted_anchor"
    broken = dict(issuer, subject="other-ca")
    assert validate_chain([leaf, broken], ["root-1"], NOW)["reason"] == "chain_broken"
    weak = parse_certificate(_cert(usage="serverAuth"))
    assert validate_chain([weak], ["ca-root"], NOW)["reason"] == "missing_usage"
    with pytest.raises(ValueError):
        validate_chain([leaf], [], NOW)


def test_trust_precedence_and_walk():
    thumb = hashlib.sha1(bytes.fromhex(DER)).hexdigest()
    assert evaluate_trust(thumb, {"trusted": [thumb], "rejected": []})["state"] == "ok"
    assert evaluate_trust(thumb, {"trusted": [], "rejected": []})["reason"] == "unknown_issuer"
    assert evaluate_trust(thumb, {"trusted": [thumb], "rejected": [thumb]})["reason"] == (
        "explicitly_rejected"
    )
    with pytest.raises(ValueError):
        evaluate_trust("00", {"trusted": [], "rejected": []})
    accepted = run_certificate_review(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["subject"] == "node-1"
    assert accepted["thumbprint"] == thumb
    refused = run_certificate_review(_doc(trust={"trusted": [], "rejected": []}))
    assert refused["stage"] == "trust"
    assert refused["stages"] == ["decode", "chain", "uri", "trust"]
    assert refused["subject"] == ""
    assert refused["thumbprint"] == ""
    assert run_certificate_review(_doc()) == accepted