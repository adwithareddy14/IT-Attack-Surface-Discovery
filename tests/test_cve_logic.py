import json

from src.correlation.ip_cve_correlation import (
    parse_cpe,
    evaluate_node,
    build_result,
)


observed_cpe_strings = [
    "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*",
    "cpe:2.3:a:jquery:jquery:1.7.1:*:*:*:*:*:*:*",
]

observed_cpes = []

for value in observed_cpe_strings:
    parsed = parse_cpe(value)
    parsed["raw_cpe"] = value
    observed_cpes.append(parsed)


def criterion(vendor, product, version="*"):
    return {
        "vulnerable": True,
        "criteria": (
            f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        ),
        "matchCriteriaId": "TEST",
    }


and_node = {
    "operator": "AND",
    "cpeMatch": [
        criterion("apache", "http_server", "2.4.6"),
        criterion("jquery", "jquery", "1.7.1"),
    ],
}

or_node = {
    "operator": "OR",
    "cpeMatch": [
        criterion("apache", "http_server", "2.4.6"),
        criterion("unknown", "unknownproduct", "1.0"),
    ],
}

negated_node = {
    "operator": "OR",
    "negate": True,
    "cpeMatch": [
        criterion("apache", "http_server", "2.4.6"),
    ],
}


def test_node_logic():
    cases = [
        ("AND", and_node, True),
        ("OR", or_node, True),
        ("NEGATION", negated_node, False),
    ]

    for name, node, expected in cases:
        actual = evaluate_node(node, observed_cpes)["state"]
        assert actual is expected, (
            f"{name}: expected {expected}, got {actual}"
        )
        print(f"PASS: {name}")


def test_negated_criterion_context():
    result = evaluate_node(negated_node, observed_cpes)

    valid = (
        len(result["criteria_results"]) == 1
        and result["criteria_results"][0].get(
            "negated_context"
        ) is True
    )

    assert valid, "Negated criterion context was not preserved"
    print("PASS: Negated criterion context")


def test_build_result_excludes_negated_criterion():
    row = {
        "ip_address": "192.0.2.10",
        "company_ids": "TEST",
        "company_names": "Test Company",
        "cve_id": "CVE-TEST-0001",
        "cpe_observations": ";".join(observed_cpe_strings),
    }

    nvd_row = {
        "configurations_json": json.dumps([negated_node]),
        "cvss_score": "7.5",
        "severity": "HIGH",
        "description": "Synthetic test record",
    }

    result = build_result(row, nvd_row)

    assert result["evidence_status"] == "NO_MATCH", (
        f"Expected NO_MATCH, got {result['evidence_status']}"
    )

    print("PASS: Build result excludes negated criterion")


if __name__ == "__main__":
    print("\nCVE CORRELATION LOGIC TESTS")
    print("-" * 45)

    test_node_logic()
    test_negated_criterion_context()
    test_build_result_excludes_negated_criterion()

    print("\nAll CVE logic tests passed.")