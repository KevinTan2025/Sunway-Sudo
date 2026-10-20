from status_support import COMMIT, ISO_A, ISO_SIZE, head_reply, json_reply, status_document

import pytest
from sudo_status import checks, config
from sudo_status.collector import classify
from sudo_status.probe import Reply


def test_protocol_hash_is_stable_and_covers_every_series():
    assert config.protocol_hash() == config.protocol_hash()
    assert len(config.protocol_hash()) == 64
    assert config.SERIES == (
        "readyz-v4",
        "readyz-v6",
        "version-v4",
        "version-v6",
        "apt-v4",
        "apt-v6",
        "iso-v4",
        "iso-v6",
    )


def test_readiness_requires_the_exact_ready_document():
    assert checks.readyz(json_reply({"status": "ready"})) == (True, "ready", None, None)
    assert checks.readyz(json_reply({"status": "not_ready"}, status=503)).reason == (
        "unexpected_http_status"
    )
    assert checks.readyz(json_reply({"status": "ready", "extra": 1})).reason == "not_ready"
    wrong_type = json_reply({"status": "ready"})
    wrong_type.headers["content-type"] = "text/html"
    assert checks.readyz(wrong_type).reason == "unexpected_content_type"
    duplicate = Reply(
        status=200,
        headers={"content-type": "application/json"},
        body=b'{"status": "ready", "status": "ready"}',
    )
    assert checks.readyz(duplicate).reason == "invalid_json"
    assert checks.readyz(Reply(reason="request_timeout")).reason == "request_timeout"


def test_version_must_identify_a_production_release():
    good = json_reply({"version": "v0.3.0-prod.5", "commit": COMMIT, "environment": "production"})
    assert checks.version(good) == (True, "production_release", "v0.3.0-prod.5", COMMIT)
    development = json_reply(
        {"version": "v0.2.0-dev.14", "commit": COMMIT, "environment": "development"}
    )
    assert checks.version(development).reason == "environment_mismatch"
    malformed = json_reply({"version": "latest", "commit": COMMIT, "environment": "production"})
    assert checks.version(malformed).reason == "version_shape"
    nan = Reply(status=200, headers={"content-type": "application/json"}, body=b"NaN")
    assert checks.version(nan).reason == "invalid_json"


def test_head_checks_need_a_numeric_length_and_the_advertised_size():
    assert checks.apt(head_reply(255850)).ok
    assert checks.apt(head_reply(10)).reason == "content_length_too_small"
    assert checks.apt(Reply(status=200, headers={})).reason == "content_length_missing"
    assert checks.apt(Reply(status=200, headers={"content-length": "-1"})).reason == (
        "content_length_missing"
    )
    assert checks.apt(head_reply(255850, status=301)).reason == "unexpected_http_status"
    assert checks.iso(head_reply(ISO_SIZE), ISO_SIZE).ok
    assert checks.iso(head_reply(ISO_SIZE - 1), ISO_SIZE).reason == "content_length_mismatch"


def test_iso_location_accepts_only_the_frozen_release_on_the_origin():
    assert checks.iso_location(status_document()) == (ISO_A, ISO_SIZE)
    for document, reason in (
        ({}, "status_shape"),
        ({"releases": []}, "iso_release_absent"),
        (status_document(size=0), "iso_not_published"),
        (status_document(ISO_A.replace(".iso", ".iso?x=1")), "iso_url_shape"),
        (status_document(ISO_A.replace("debian-13-dvd-1", "debian-12-dvd-1")), "iso_url_shape"),
        (status_document("/iso/releases/../etc/passwd"), "iso_url_shape"),
    ):
        with pytest.raises(ValueError, match=reason):
            checks.iso_location(document)
    foreign = status_document()
    foreign["releases"][1]["download_url"] = "https://attacker.invalid" + ISO_A
    with pytest.raises(ValueError, match="iso_url_shape"):
        checks.iso_location(foreign)


@pytest.mark.parametrize(
    ("verdict", "control", "expected"),
    [
        (checks.Verdict(True, "ready"), False, ("success", "ready", None)),
        (
            checks.Verdict(False, "connection_refused"),
            True,
            ("failure", "connection_refused", None),
        ),
        (
            checks.Verdict(False, "dns_failed"),
            False,
            ("missing", "collector_network", "dns_failed"),
        ),
    ],
)
def test_failures_are_attributed_to_sudo_only_when_the_control_check_worked(
    verdict, control, expected
):
    assert classify(verdict, control) == expected
