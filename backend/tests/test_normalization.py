import pytest
from app.services.normalization import normalize_raw_indicator, defang_clean, detect_ioc_type, canonicalize_ioc_value
from app.models.ioc import IOCType, ThreatSeverity

def test_defang_clean():
    assert defang_clean("192[.]168[.]1[.]1") == "192.168.1.1"
    assert defang_clean("hxxps://malicious[.]site/payload") == "https://malicious.site/payload"
    assert defang_clean("test(.)domain(.)com") == "test.domain.com"

def test_detect_ioc_types():
    # IPv4 detection
    assert detect_ioc_type("194.26.29.112") == IOCType.IP
    assert detect_ioc_type("8.8.8.8") == IOCType.IP
    assert detect_ioc_type("127.0.0.1") == IOCType.IP
    assert detect_ioc_type("255.255.255.255") == IOCType.IP
    assert detect_ioc_type("0.0.0.0") == IOCType.IP

    # IPv6 detection
    assert detect_ioc_type("2001:0db8:85a3:0000:0000:8a2e:0370:7334") == IOCType.IP
    assert detect_ioc_type("2001:db8::1") == IOCType.IP
    assert detect_ioc_type("::1") == IOCType.IP
    assert detect_ioc_type("::") == IOCType.IP
    assert detect_ioc_type("fe80::1ff:fe23:4567:890a") == IOCType.IP
    assert detect_ioc_type("::ffff:192.0.2.1") == IOCType.IP

    # Domains, URLs, Hashes
    assert detect_ioc_type("evil-c2.com") == IOCType.DOMAIN
    assert detect_ioc_type("sub.domain.co.uk") == IOCType.DOMAIN
    assert detect_ioc_type("a.co") == IOCType.DOMAIN
    assert detect_ioc_type("http://badsite.com/malware.exe") == IOCType.URL
    assert detect_ioc_type("https://example.com/path?q=1#hash") == IOCType.URL
    assert detect_ioc_type("http://192.168.1.1:8080/admin") == IOCType.URL
    assert detect_ioc_type("http://[2001:db8::1]:8080/path") == IOCType.URL
    assert detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == IOCType.SHA256
    assert detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e") == IOCType.MD5
    assert detect_ioc_type("D41D8CD98F00B204E9800998ECF8427E") == IOCType.MD5
    assert detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == IOCType.SHA1

def test_reject_invalid_and_malformed_indicators():
    # Empty inputs
    with pytest.raises(ValueError, match="cannot be empty"):
        detect_ioc_type("")
    with pytest.raises(ValueError, match="cannot be empty"):
        detect_ioc_type("   ")

    # Invalid IPv4 octets & boundary overflows
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("999.999.999.999")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("256.1.1.1")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("1.2.3.4.5")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("1.2.3.-1")

    # Invalid IPv6 addresses
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("2001:0db8:85a3:0000:0000:8a2e:0370:7334:extra")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("2001:xyz::1")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type(":::")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("1200::AB00:1234::2552")

    # Invalid domains
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("-bad.com")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("bad-.com")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("nodot")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type(".com")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("domain.c")

    # Malformed URLs & invalid URL hosts
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("http://")
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("https://")
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("http://?query=1")
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("http://:8080/path")
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("http://999.999.999.999/malware")
    with pytest.raises(ValueError, match="Malformed URL structure"):
        detect_ioc_type("http://[invalid:ipv6]:8080/path")

    # Invalid hashes
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("d41d8cd98f00b204e9800998ecf8427") # 31 chars
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("d41d8cd98f00b204e9800998ecf8427g") # non-hex
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd8070") # 39 chars
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85") # 63 chars

    # Max length boundary limit
    with pytest.raises(ValueError, match="exceeds maximum allowed length"):
        detect_ioc_type("a" * 2050)

    # Unrecognized arbitrary strings
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("not_an_ioc_string")
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator"):
        detect_ioc_type("12345")

def test_normalize_raw_indicator_rejects_bypass_with_explicit_type():
    # Attempting to bypass validation by providing explicit ioc_type MUST FAIL
    with pytest.raises(ValueError, match="Invalid or unrecognized indicator format"):
        normalize_raw_indicator({"value": "999.999.999.999", "ioc_type": "ip"})

    with pytest.raises(ValueError, match="Invalid or unrecognized indicator format"):
        normalize_raw_indicator({"value": "-bad.com", "ioc_type": "domain"})

    with pytest.raises(ValueError, match="Malformed URL structure"):
        normalize_raw_indicator({"value": "http://", "ioc_type": "url"})

    with pytest.raises(ValueError, match="Invalid or unrecognized indicator format"):
        normalize_raw_indicator({"value": "badhash", "ioc_type": "sha256"})

    # Type mismatch must be rejected
    with pytest.raises(ValueError, match="does not match detected type"):
        normalize_raw_indicator({"value": "evil-c2.com", "ioc_type": "ip"})

    with pytest.raises(ValueError, match="does not match detected type"):
        normalize_raw_indicator({"value": "194.26.29.112", "ioc_type": "domain"})

def test_normalize_raw_indicator():
    raw = {
        "value": "185[.]220[.]101[.]5",
        "source": "AlienVault OTX",
        "confidence": 88.0,
        "severity": "HIGH",
        "threat_category": "Tor Exit Node",
        "is_simulated": False
    }
    item = normalize_raw_indicator(raw)
    assert item.value == "185.220.101.5"
    assert item.ioc_type == IOCType.IP
    assert item.severity == ThreatSeverity.HIGH
    assert item.confidence == 88.0
    assert item.is_simulated is False
    assert item.enrichment.threat_category == "Tor Exit Node"


def test_type_aware_canonical_ioc_identity_and_false_collision_prevention():
    """P3: Canonical identity normalizes case/format per IOC type without corrupting URL paths/queries."""
    # Domains normalize case
    assert canonicalize_ioc_value("EVIL-C2.COM", IOCType.DOMAIN) == "evil-c2.com"
    assert canonicalize_ioc_value("evil-c2.com", IOCType.DOMAIN) == "evil-c2.com"

    # IPv4 & IPv6 canonical RFC 5952 form
    assert canonicalize_ioc_value("198[.]51[.]100[.]5", IOCType.IP) == "198.51.100.5"
    assert canonicalize_ioc_value("2001:0DB8:0000:0000:0000:0000:0000:0001", IOCType.IP) == "2001:db8::1"
    assert canonicalize_ioc_value("2001:db8::1", IOCType.IP) == "2001:db8::1"
    assert canonicalize_ioc_value("::FFFF:192.0.2.1", IOCType.IP) == "::ffff:c000:201"
    assert canonicalize_ioc_value("::ffff:192.0.2.1", IOCType.IP) == "::ffff:c000:201"
    assert canonicalize_ioc_value("::ffff:c000:201", IOCType.IP) == "::ffff:c000:201"

    # File hashes lowercase consistently
    upper_sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    assert canonicalize_ioc_value(upper_sha256, IOCType.SHA256) == upper_sha256.lower()
    assert canonicalize_ioc_value("D41D8CD98F00B204E9800998ECF8427E", IOCType.MD5) == "d41d8cd98f00b204e9800998ecf8427e"

    # URLs normalize scheme/host/default-port/bracketed-IPv6 while keeping path & query case-sensitive
    u1 = canonicalize_ioc_value("HXXP://EVIL.COM:80/Malware/Payload.exe?Token=AbC", IOCType.URL)
    u2 = canonicalize_ioc_value("http://evil.com/Malware/Payload.exe?Token=AbC", IOCType.URL)
    assert u1 == "http://evil.com/Malware/Payload.exe?Token=AbC"
    assert u1 == u2

    # Different case in URL path or query must NEVER falsely collide
    u_diff_path = canonicalize_ioc_value("http://evil.com/malware/payload.exe?Token=AbC", IOCType.URL)
    u_diff_query = canonicalize_ioc_value("http://evil.com/Malware/Payload.exe?Token=abc", IOCType.URL)
    u_diff_scheme = canonicalize_ioc_value("https://evil.com/Malware/Payload.exe?Token=AbC", IOCType.URL)
    assert u_diff_path != u1
    assert u_diff_query != u1
    assert u_diff_scheme != u1

    # IPv6 literal inside URL host canonicalizes cleanly without touching path case
    u_v6_a = canonicalize_ioc_value("HTTPS://[2001:0DB8::1]:443/DropZone/Bin", IOCType.URL)
    u_v6_b = canonicalize_ioc_value("https://[2001:db8::1]/DropZone/Bin", IOCType.URL)
    assert u_v6_a == "https://[2001:db8::1]/DropZone/Bin"
    assert u_v6_a == u_v6_b
