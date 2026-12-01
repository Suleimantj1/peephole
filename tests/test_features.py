import pytest

from peephole.features import _to_ascii, explain, extract, normalize_url, registered_domain


def test_ip_host_is_flagged():
    f = extract("http://192.168.10.5/login/verify")
    assert f["has_ip_host"] == 1
    assert f["suspicious_word_count"] >= 2


def test_brand_on_foreign_domain_is_flagged():
    assert extract("http://paypal.secure-check.example.ru/signin")["brand_impersonation"] >= 1


def test_brand_on_its_own_domain_is_not_flagged():
    f = extract("https://www.paypal.com/signin")
    assert f["brand_impersonation"] == 0
    assert f["uses_https"] == 1
    assert f["official_brand_domain"] == 1


def test_lookalike_domain_is_flagged():
    assert extract("http://paypai.com/login")["brand_lookalike"] >= 1


def test_punycode_is_flagged():
    assert extract("http://xn--pypal-4ve.com")["punycode_host"] == 1


def test_unicode_domain_is_flagged_and_idna_normalized():
    f = extract("https://аррӏе.com")
    assert f["non_ascii_host"] == 1
    assert f["punycode_host"] == 1


def test_mixed_alphabet_brand_is_flagged_as_homoglyph():
    f = extract("https://аррӏе.com")
    assert f["homoglyph_brand_impersonation"] >= 1
    assert any("another alphabet" in reason for reason in explain("https://аррӏе.com"))


def test_idna_2008_mapping_is_used_not_the_old_codec():
    # IDNA 2003 (Python's built-in codec) gives "fass.de". IDNA 2008 with UTS #46 gives the punycode below.
    assert _to_ascii("faß.de") == "xn--fa-hia.de"


def test_uppercase_and_trailing_dot_are_normalized():
    f = extract("HTTPS://WWW.PAYPAL.COM./signin")
    assert f["official_brand_domain"] == 1
    assert f["brand_impersonation"] == 0


def test_at_sign_in_host_is_flagged():
    assert extract("http://paypal.com@203-evil.example.tk/")["has_at_symbol"] == 1


def test_ipv6_is_accepted_and_detected():
    assert extract("http://[2001:db8::1]/login")["has_ip_host"] == 1


def test_public_suffix_list_handles_common_suffixes():
    assert registered_domain("login.example.co.uk") == "example.co.uk"
    assert registered_domain("a.b.example.com.ng") == "example.com.ng"


def test_invalid_schemes_and_hosts_are_rejected():
    for value in (
        "javascript:alert(1)",
        "https:///missing-host",
        "https://bad host.com",
        "https://example.com:99999",
        "https://example.com/#fragment",
        "https://%65xample.com/",
    ):
        with pytest.raises(ValueError):
            normalize_url(value)


def test_data_uri_and_backslash_tricks_are_rejected():
    for value in ("data:text/html,<script>alert(1)</script>", "https://paypal.com\\@evil.example.com/"):
        with pytest.raises(ValueError):
            normalize_url(value)


def test_punycode_prefix_hyphens_are_not_counted():
    f = extract("https://faß.de")
    assert f["punycode_host"] == 1
    assert f["num_hyphens_host"] == 0


def test_scheme_is_added_when_missing():
    assert normalize_url("example.com") == "https://example.com"


def test_explain_gives_plain_reasons():
    assert any("IP address" in reason for reason in explain("http://192.168.10.5/login"))


def test_plain_legitimate_site_has_no_reasons():
    assert explain("https://www.example.com/") == []
