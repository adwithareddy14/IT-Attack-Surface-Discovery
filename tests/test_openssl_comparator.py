import pytest

from src.correlation.ip_cve_correlation import (
    compare_openssl_versions,
    compare_cpe_versions,
)


@pytest.mark.parametrize(
    "left,right,expected",
    [
        ("1.0.2", "1.0.2a", -1),
        ("1.0.2k", "1.0.2o", -1),
        ("1.0.2k", "1.0.2r", -1),
        ("1.0.2t", "1.0.2za", -1),
        ("1.0.2za", "1.0.2zb", -1),
        ("1.0.2zp", "1.0.2zq", -1),
        ("1.0.2zs", "1.0.2zt", -1),
        ("1.0.2k", "1.1.1d", -1),
        ("1.0.2k", "1.0.2k", 0),
        ("1.0.2k", "1.0.2j", 1),
    ],
)
def test_openssl_version_comparison(left, right, expected):
    assert compare_openssl_versions(left, right) == expected


def test_openssl_comparator_dispatch():
    criterion = {"vendor": "openssl", "product": "openssl"}

    assert compare_cpe_versions(
        "1.0.2k", "1.0.2o", criterion
    ) == -1


def test_generic_comparator_dispatch():
    criterion = {"vendor": "apache", "product": "http_server"}

    assert compare_cpe_versions(
        "2.4.6", "2.4.7", criterion
    ) == -1