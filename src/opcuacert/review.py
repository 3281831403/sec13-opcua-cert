"""OPC UA application certificate review.

A certificate record names the encoded blob, the subject, the issuer, the
application URI, the key usage list, the validity window and the subject
alternative names.  The application URI is a URN whose scheme and host fold to
lower case, while the vendor and product labels are written in lower case
already.  A review builds the thumbprint over the encoded blob, walks the chain
to a configured anchor, binds the application URI to a subject alternative name
and asks the trust list whether the issuer is rejected.  It walks decode, chain,
uri, trust and emit; a refusal stops at its own stage, keeps the stages already
walked and clears the subject and thumbprint it would publish.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import re

ERROR = "invalid application certificate"
STAGES = ("decode", "chain", "uri", "trust", "emit")
USAGES = ("digitalSignature", "keyEncipherment", "clientAuth", "serverAuth")
MAX_CHAIN = 3
MAX_SANS = 8
MAX_LABEL = 64
MAX_DER = 256
MAX_COMPONENT = 32
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
COMPONENT_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
HOST_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{1,62}")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def profile():
    """Report the certificate vocabulary and the review stages."""
    return {
        "stages": list(STAGES),
        "usages": list(USAGES),
        "max_chain": MAX_CHAIN,
        "max_sans": MAX_SANS,
        "max_der": MAX_DER,
        "thumbprint": "sha1",
    }


def normalize_appuri(text):
    """Fold one application URI into its canonical lower case host form."""
    body = _text(text, 120)
    parts = body.split(":")
    if len(parts) not in (4, 5):
        raise ValueError(ERROR)
    scheme, host, vendor, product = parts[0], parts[1].lower(), parts[2], parts[3]
    if scheme.lower() != "urn":
        raise ValueError(ERROR)
    # The host is folded to lower case before the hostname rules are applied.
    if not HOST_PATTERN.fullmatch(host):
        raise ValueError(ERROR)
    if not COMPONENT_PATTERN.fullmatch(vendor) or not COMPONENT_PATTERN.fullmatch(product):
        raise ValueError(ERROR)
    instance = ""
    if len(parts) == 5:
        if not re.fullmatch(r"[0-9]{1,4}", parts[4]):
            raise ValueError(ERROR)
        instance = parts[4]
    tail = ":" + instance if instance else ""
    return "urn:%s:%s:%s%s" % (host, vendor, product, tail)


def parse_certificate(text):
    """Decode one certificate record."""
    parts = _text(text, 400).split("|")
    if len(parts) != 8:
        raise ValueError(ERROR)
    der, subject, issuer, appuri, usage, start, end, sans = parts
    der = _hex(der, MAX_DER)
    if len(der) % 2 or len(der) < 16:
        raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(subject) or not NAME_PATTERN.fullmatch(issuer):
        raise ValueError(ERROR)
    folded_uri = normalize_appuri(appuri)
    rights = tuple(usage.split("+"))
    if not rights or len(set(rights)) != len(rights):
        raise ValueError(ERROR)
    if any(item not in USAGES for item in rights):
        raise ValueError(ERROR)
    names = tuple(_text(item, 120) for item in sans.split(","))
    folded_sans = tuple(normalize_appuri(item) for item in names)
    if len(folded_sans) > MAX_SANS:
        raise ValueError(ERROR)
    if len(set(folded_sans)) != len(folded_sans):
        raise ValueError(ERROR)
    return {
        "der": der,
        "subject": subject,
        "issuer": issuer,
        "appuri": folded_uri,
        "usage": rights,
        "start": _utc(start),
        "end": _utc(end),
        "sans": folded_sans,
    }


def build_thumbprint(der):
    """Hash the encoded certificate into its 160-bit thumbprint."""
    body = _hex(der, MAX_DER)
    if len(body) % 2 or len(body) < 16:
        raise ValueError(ERROR)
    return hashlib.sha1(bytes.fromhex(body)).hexdigest()


def check_application_uri(cert):
    """Bind the canonical application URI to a matching SAN."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(cert, dict):
        raise ValueError(ERROR)
    try:
        wanted = normalize_appuri(cert["appuri"])
        sans = [normalize_appuri(name) for name in cert["sans"]]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if wanted not in sans:
        result["reason"] = "application_uri_missing"
        return result
    result["state"] = "ok"
    return result


def validate_chain(chain, anchors, now):
    """Walk one presented chain to a configured anchor inside its window."""
    result = {"state": "rejected", "reason": "", "leaf": {}}
    if not isinstance(chain, (list, tuple)) or not 1 <= len(chain) <= MAX_CHAIN:
        result["reason"] = "chain_unusable"
        return result
    if not isinstance(anchors, (list, tuple)) or not anchors:
        raise ValueError(ERROR)
    for item in chain:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
    for left, right in zip(chain, chain[1:]):
        if left["issuer"] != right["subject"]:
            result["reason"] = "chain_broken"
            return result
    if chain[-1]["issuer"] not in anchors:
        result["reason"] = "untrusted_anchor"
        return result
    moment = _utc(now)
    for item in chain:
        if moment < item["start"]:
            result["reason"] = "not_yet_valid"
            return result
        if moment >= item["end"]:
            result["reason"] = "expired"
            return result
    leaf = chain[0]
    if "digitalSignature" not in leaf["usage"]:
        result["reason"] = "missing_usage"
        return result
    result.update(state="ok", leaf=dict(leaf))
    return result


def evaluate_trust(thumbprint, trust_list):
    """Decide the trust state of one thumbprint."""
    if not isinstance(trust_list, dict) or set(trust_list) != {"trusted", "rejected"}:
        raise ValueError(ERROR)
    body = _hex(thumbprint, 64)
    if len(body) != 40:
        raise ValueError(ERROR)
    if body in trust_list["rejected"]:
        return {"state": "rejected", "reason": "explicitly_rejected"}
    if body not in trust_list["trusted"]:
        return {"state": "rejected", "reason": "unknown_issuer"}
    return {"state": "ok", "reason": ""}


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # The stage table keeps every stage walked up to and including the stage
    # where the review stopped.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["subject"] = ""
    result["appuri"] = ""
    result["thumbprint"] = ""
    return result


def run_certificate_review(document):
    """Walk decode, chain, uri, trust and emit for one application."""
    result = {
        "state": "rejected",
        "stage": "decode",
        "reason": "",
        "stages": [],
        "subject": "",
        "appuri": "",
        "thumbprint": "",
    }
    if not isinstance(document, dict) or set(document) != {"chain", "anchors", "now", "trust"}:
        return _reject(result, "decode", "malformed_document")
    try:
        chain = tuple(parse_certificate(item) for item in document["chain"])
    except (TypeError, ValueError):
        return _reject(result, "decode", "malformed_certificate")
    walked = validate_chain(chain, document["anchors"], document["now"])
    if walked["state"] != "ok":
        return _reject(result, "chain", walked["reason"])
    bound = check_application_uri(chain[0])
    if bound["state"] != "ok":
        return _reject(result, "uri", bound["reason"])
    thumbprint = build_thumbprint(chain[0]["der"])
    decision = evaluate_trust(thumbprint, document["trust"])
    if decision["state"] != "ok":
        return _reject(result, "trust", decision["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        subject=chain[0]["subject"],
        appuri=chain[0]["appuri"],
        thumbprint=thumbprint,
    )
    return result
