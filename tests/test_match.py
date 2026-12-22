import pytest

from kevassets.match import (AFFECTED, NOT_AFFECTED, UNKNOWN, check_version,
                             find_candidates, normalise)


def nvd_range(**bounds):
    row = {"exact": "*", "update_label": "*", "start_inc": None, "start_exc": None,
           "end_inc": None, "end_exc": None}
    return row | bounds


def status(version, *rows):
    return check_version(version, list(rows))[0]


def test_range_boundaries():
    row = nvd_range(start_inc="2.0", end_exc="2.15.0")
    assert status("2.0", row) == AFFECTED
    assert status("2.14.9", row) == AFFECTED
    assert status("2.15.0", row) == NOT_AFFECTED
    assert status("1.9", row) == NOT_AFFECTED


def test_other_two_boundaries():
    row = nvd_range(start_exc="1.0", end_inc="2.0")
    assert status("1.0", row) == NOT_AFFECTED
    assert status("2.0", row) == AFFECTED


def test_exact_version():
    assert status("2.4.49", nvd_range(exact="2.4.49")) == AFFECTED
    assert status("2.4.51", nvd_range(exact="2.4.49")) == NOT_AFFECTED


def test_any_range_is_enough():
    assert status("3.0", nvd_range(end_exc="1.0"), nvd_range(start_inc="3.0")) == AFFECTED


def test_unknown_cases():
    row = nvd_range(end_exc="2.0")
    assert status("", row) == UNKNOWN
    assert status("1.0.1f", row) == UNKNOWN
    assert status("1.0") == UNKNOWN  # no ranges at all
    assert status("1.0", nvd_range(exact="-")) == UNKNOWN
    assert status("13.1", nvd_range(end_exc="13.1-49.15")) == UNKNOWN
    assert status("2019", nvd_range(exact="2019", update_label="cu12")) == UNKNOWN


def test_one_unclear_range_blocks_not_affected():
    assert status("5.0", nvd_range(end_exc="1.0"), nvd_range(end_exc="9-b1")) == UNKNOWN


def test_a_clear_bound_still_excludes():
    assert status("3.0", nvd_range(start_inc="2.0-beta9", end_exc="2.3.1")) == NOT_AFFECTED


def test_normalise():
    assert normalise("  7-Zip ") == "7 zip"
    assert normalise("NetScaler   ADC") == "netscaler adc"


KEV = [{"cve": "CVE-1", "vendor": "Apache", "product": "Log4j2"},
       {"cve": "CVE-2", "vendor": "Oracle", "product": "HTTP Server Plug-in"}]
ALIASES = [{"vendor": "Apache", "product": "Log4j", "kev_vendor": "Apache",
            "kev_product": "Log4j2", "cpe_vendor": "apache", "cpe_product": "log4j",
            "catch_all": ""}]


def test_alias_then_exact_name_and_nothing_fuzzy():
    cpes = {("apache", "log4j")}
    assert find_candidates("apache", "LOG4J", ALIASES, KEV) == {"CVE-1": (cpes, False)}
    assert find_candidates("Apache", "Log4j2", ALIASES, KEV) == {"CVE-1": (set(), False)}
    assert find_candidates("Oracle", "HTTP Server", ALIASES, KEV) == {}


@pytest.mark.parametrize("version, bounds", [
    ("9", {"start_inc": "9.0.1", "end_exc": "9.0.99"}),
    ("2.4", {"exact": "2.4.49"}),
    ("9.0", {"end_exc": "9.0.31"}),
])
def test_short_version_is_unknown(version, bounds):
    assert status(version, nvd_range(**bounds)) == UNKNOWN


def test_short_version_clearly_outside_is_still_not_affected():
    assert status("8", nvd_range(start_inc="9.0.1", end_exc="9.0.99")) == NOT_AFFECTED


@pytest.mark.parametrize("version, bounds", [
    ("15.2.986", {"exact": "2019", "update_label": "cumulative_update_12"}),
    ("15.2.986", {"end_exc": "2019"}),
    ("2019", {"end_exc": "15.2.1544"}),
])
def test_other_numbering_scheme_is_unknown(version, bounds):
    assert status(version, nvd_range(**bounds)) == UNKNOWN
