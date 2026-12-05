import time

import pytest

from app.models import IncidentReport
from app.safety import redact, redact_report
from app.safety.redact import merge_kinds

# Fake secrets are glued together at runtime so secret scanners do not flag this file.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GOOGLE_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
GITHUB_TOKEN = "ghp" + "_abcdefghijklmnopqrstuvwxyz0123456789"
BEGIN_RSA, END_RSA = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
BEGIN_PKCS8 = "-----BEGIN " + "PRIVATE KEY-----"

# (text containing a secret, the secret itself, expected placeholder, expected kind)
SECRET_CASES = [
    ("AWS key {} leaked".format(AWS_KEY), AWS_KEY, "[REDACTED_AWS_KEY]", "AWS key"),
    ("key {} in config".format(GOOGLE_KEY), GOOGLE_KEY, "[REDACTED_API_KEY]", "API key"),
    ("Authorization: Bearer abc123.def-456_ghi789", "abc123.def-456_ghi789", "Bearer [REDACTED_TOKEN]", "token"),
    ("jwt {} failed".format(JWT), JWT, "[REDACTED_TOKEN]", "token"),
    ("github {} pushed".format(GITHUB_TOKEN), GITHUB_TOKEN, "[REDACTED_TOKEN]", "token"),
    ("db password=hunter2; retrying", "hunter2", "password=[REDACTED_SECRET]", "secret"),
    ('aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG"', "wJalrXUtnFEMI", "aws_secret_access_key = [REDACTED_SECRET]", "secret"),
    ("client_secret: s3cr3tValue", "s3cr3tValue", "client_secret: [REDACTED_SECRET]", "secret"),
    (
        "{}\nMIIEowIBAAKCAQEA\n{} in repo".format(BEGIN_RSA, END_RSA),
        "MIIEowIBAAKCAQEA",
        "[REDACTED_PRIVATE_KEY]",
        "private key",
    ),
    ("truncated {}\nMIIEvQIBADANBgkq".format(BEGIN_PKCS8), "MIIEvQIBADANBgkq", "[REDACTED_PRIVATE_KEY]", "private key"),
    ("reported by ops.lead@example.com today", "ops.lead@example.com", "[REDACTED_EMAIL]", "email address"),
    ("traffic from 10.0.12.7 spiked", "10.0.12.7", "[REDACTED_IP]", "IP address"),
    ("charged card 4111 1111 1111 1111 twice", "4111 1111 1111 1111", "[REDACTED_CARD]", "card number"),
    ("call +91 98765 43210 for access", "98765 43210", "[REDACTED_PHONE]", "phone number"),
    ("call (555) 123-4567 now", "123-4567", "[REDACTED_PHONE]", "phone number"),
    ("customer 9876543210 cannot pay", "9876543210", "[REDACTED_PHONE]", "phone number"),
]


@pytest.mark.parametrize("text, secret, placeholder, kind", SECRET_CASES)
def test_each_pattern_is_redacted(text, secret, placeholder, kind):
    result = redact(text)
    assert secret not in result.text
    assert placeholder in result.text
    assert result.kinds == (kind,)
    assert result.found


@pytest.mark.parametrize(
    "text",
    [
        "Checkout returns 500 errors for 2500 users since 10:30.",
        "Deploy v1.2.3.4.5 rolled out on 2026-12-05 at 1030.",
        "Event at unix time 1764950400 and 1764950400000 ms.",
        "Password reset emails are failing and the token expired.",
        "Order 4111111111111112 failed (not a valid card number).",
        "Bad address 256.1.1.1 in the config.",
    ],
)
def test_ordinary_incident_text_is_left_alone(text):
    result = redact(text)
    assert result.text == text
    assert result.kinds == ()
    assert not result.found


def test_already_redacted_value_is_not_redacted_twice():
    result = redact("api_key=" + GOOGLE_KEY)
    assert result.text == "api_key=[REDACTED_API_KEY]"
    assert result.kinds == ("API key",)


def test_several_kinds_are_listed_once_each_in_fixed_order():
    result = redact("mail a@example.com and b@example.com from 10.0.0.1 with " + AWS_KEY)
    assert result.kinds == ("AWS key", "email address", "IP address")
    assert result.text.count("[REDACTED_EMAIL]") == 2


def test_kinds_never_contain_the_values():
    result = redact("password=hunter2 ops@example.com")
    assert all("hunter2" not in kind and "example" not in kind for kind in result.kinds)


def test_merge_kinds_dedupes_and_keeps_rule_order():
    assert merge_kinds(("IP address",), ("token", "IP address"), ()) == ("token", "IP address")


def test_redact_report_covers_title_description_and_service():
    report = IncidentReport(
        title="Key {} leaked".format(AWS_KEY),
        description="Found by ops@example.com in the build logs.",
        service="billing ops@example.com",
    )
    safe, kinds = redact_report(report)
    assert "AKIA" not in safe.title
    assert "ops@example.com" not in safe.description
    assert "ops@example.com" not in safe.service
    assert kinds == ("AWS key", "email address")
    assert report.title.startswith("Key AKIA")  # the original is not changed


def test_redact_report_without_service():
    safe, kinds = redact_report(IncidentReport(title="Site down", description="Everything returns 503."))
    assert safe.service is None
    assert kinds == ()


@pytest.mark.parametrize(
    "hostile",
    ["a." * 2500, "1" * 5000, "a" * 4999 + "@", "1 " * 2500, "x=" * 2500, BEGIN_PKCS8 * 150],
)
def test_long_hostile_input_stays_fast(hostile):
    start = time.perf_counter()
    redact(hostile)
    assert time.perf_counter() - start < 1.0
