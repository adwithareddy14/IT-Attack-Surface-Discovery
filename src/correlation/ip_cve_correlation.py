
import json
import re
from pathlib import Path

import pandas as pd
from packaging.version import Version, InvalidVersion
from cpe.cpe2_2 import CPE2_2
from cpe.cpe2_3 import CPE2_3


SHODAN_FILE = Path("data/processed/shodan_cve_inventory.csv")
NVD_FILE = Path("data/processed/nvd_cve_details.csv")
OUTPUT_FILE = Path("data/processed/ip_cve_correlation.csv")


# ---------------------------------------------------------
# CPE PARSING
# ---------------------------------------------------------

def parse_cpe(value):
    if not value:
        return None

    value = value.strip()

    try:
        if value.startswith("cpe:/"):
            parsed = CPE2_2(value)
        elif value.startswith("cpe:2.3:"):
            parsed = CPE2_3(value)
        else:
            return None

        def component(name):
            values = getattr(parsed, "get_" + name)()
            return values[0] if values else ""

        return {
            "part": component("part"),
            "vendor": component("vendor"),
            "product": component("product"),
            "version": component("version"),
            "update": component("update"),
            "edition": component("edition"),
            "language": component("language"),
            "software_edition": component("software_edition"),
            "target_software": component("target_software"),
            "target_hardware": component("target_hardware"),
            "other": component("other"),
        }

    except Exception:
        return None


def split_cpes(value):
    results = []

    for item in value.split(";"):
        item = item.strip()

        if not item:
            continue

        parsed = parse_cpe(item)

        if parsed:
            parsed["raw_cpe"] = item
            results.append(parsed)

    return results


# ---------------------------------------------------------
# VERSION COMPARISON
# ---------------------------------------------------------

def compare_versions(left, right):
    """Return -1, 0, 1, or None when comparison is unsupported."""

    if not left or not right:
        return None

    left = left.strip()
    right = right.strip()

    if (
        re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", left)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", right)
    ):
        a = tuple(int(x) for x in left.split("."))
        b = tuple(int(x) for x in right.split("."))

        length = max(len(a), len(b))
        a += (0,) * (length - len(a))
        b += (0,) * (length - len(b))

        return (a > b) - (a < b)

    if left.lower() == right.lower():
        return 0

    try:
        a = Version(left)
        b = Version(right)
        return (a > b) - (a < b)

    except InvalidVersion:
        return None

def compare_openssl_versions(left, right):
    """Compare OpenSSL legacy lettered release versions."""

    def version_key(value):
        match = re.fullmatch(
            r"(\d+(?:\.\d+){1,3})([a-z]{0,2})",
            value.strip().lower()
        )

        if not match:
            return None

        numbers = tuple(
            int(x) for x in match.group(1).split(".")
        )
        suffix = match.group(2)

        if suffix == "":
            suffix_rank = 0
        elif len(suffix) == 1:
            suffix_rank = ord(suffix) - 96
        elif suffix.startswith("z"):
            suffix_rank = 26 + ord(suffix[1]) - 96
        else:
            return None

        return numbers, suffix_rank

    a = version_key(left)
    b = version_key(right)

    if a is None or b is None:
        return None

    length = max(len(a[0]), len(b[0]))

    left_numbers = a[0] + (0,) * (length - len(a[0]))
    right_numbers = b[0] + (0,) * (length - len(b[0]))

    left_key = (left_numbers, a[1])
    right_key = (right_numbers, b[1])

    return (left_key > right_key) - (left_key < right_key)


def compare_cpe_versions(left, right, criterion):
    """Use OpenSSL-specific comparison only for OpenSSL CPEs."""

    if (
        criterion.get("vendor", "").lower() == "openssl"
        and criterion.get("product", "").lower() == "openssl"
    ):
        return compare_openssl_versions(left, right)

    return compare_versions(left, right)


def check_version(observed, criterion, item):
    """Evaluate exact CPE version and NVD version boundaries."""

    if not observed:
        return "UNKNOWN"

    observed = observed.strip()
    exact = criterion.get("version", "").strip()

    if exact == "-":
        if observed == "-":
            return "MATCH"
        if observed == "*":
            return "UNKNOWN"
        return "NO_MATCH"

    boundaries = [
        ("versionStartIncluding", lambda x: x >= 0),
        ("versionStartExcluding", lambda x: x > 0),
        ("versionEndIncluding", lambda x: x <= 0),
        ("versionEndExcluding", lambda x: x < 0),
    ]

    has_boundaries = any(
        item.get(field, "") for field, _ in boundaries
    )

    if exact == "*" and not has_boundaries:
        return "UNKNOWN"

    if observed == "*":
        return "UNKNOWN"

    if observed == "-":
        return "NO_MATCH"

    if exact and exact != "*":
        result = compare_cpe_versions(observed, exact, criterion)

        if result is None:
            return "MANUAL_REVIEW"

        if result != 0:
            return "NO_MATCH"

    for field, condition in boundaries:
        boundary = item.get(field, "")

        if not boundary:
            continue

        result = compare_cpe_versions(observed, boundary, criterion)

        if result is None:
            return "MANUAL_REVIEW"

        if not condition(result):
            return "NO_MATCH"

    if exact and exact != "*":
        return "MATCH"

    if has_boundaries:
        return "MATCH"

    return "UNKNOWN"


# ---------------------------------------------------------
# CPE IDENTITY MATCHING
# ---------------------------------------------------------

def same_product(observed, criterion):
    """Check CPE identity and attributes using wildcard semantics."""

    required_fields = ("part", "vendor", "product")

    for field in required_fields:
        left = observed.get(field, "")
        right = criterion.get(field, "")

        if not left or not right:
            return False

        if right == "*":
            continue

        if right == "-":
            if left != "-":
                return False
            continue

        if left in ("*", "-"):
            return False

        if left.lower() != right.lower():
            return False

    optional_fields = (
        "update",
        "edition",
        "language",
        "software_edition",
        "target_software",
        "target_hardware",
        "other",
    )

    for field in optional_fields:
        left = observed.get(field, "")
        right = criterion.get(field, "")

        if right in ("", "*"):
            continue

        if right == "-":
            if left != "-":
                return False
            continue

        if left in ("", "*", "-"):
            return False

        if left.lower() != right.lower():
            return False

    return True


# ---------------------------------------------------------
# EVALUATE ONE NVD CPE CRITERION
# ---------------------------------------------------------

def evaluate_criterion(item, observed_cpes):
    criterion = parse_cpe(item.get("criteria", ""))

    if not criterion:
        return {
            "state": None,
            "vulnerable": item.get("vulnerable"),
            "criteria": item.get("criteria", ""),
            "match_criteria_id": item.get("matchCriteriaId", ""),
            "matched_cpes": [],
            "uncertain_cpes": [],
            "reason": "CPE_CRITERION_PARSE_FAILED",
        }

    product_matches = []
    uncertain_matches = []

    for observed in observed_cpes:
        if not same_product(observed, criterion):
            continue

        version_status = check_version(
            observed["version"],
            criterion,
            item
        )

        entry = {
            "observed_cpe": observed["raw_cpe"],
            "version_status": version_status,
        }

        if version_status == "MATCH":
            product_matches.append(entry)

        elif version_status in ("UNKNOWN", "MANUAL_REVIEW"):
            uncertain_matches.append(entry)

    if product_matches:
        state = True
        reason = "PRODUCT_AND_VERSION_MATCH"

    elif uncertain_matches:
        state = None
        reason = "VERSION_UNCERTAIN"

    else:
        state = False
        reason = "NO_CPE_MATCH"

    return {
        "state": state,
        "vulnerable": item.get("vulnerable"),
        "criteria": item.get("criteria", ""),
        "match_criteria_id": item.get("matchCriteriaId", ""),
        "matched_cpes": product_matches,
        "uncertain_cpes": uncertain_matches,
        "reason": reason,
    }


# ---------------------------------------------------------
# THREE-STATE LOGICAL EVALUATION
# ---------------------------------------------------------

def combine_states(operator, states):
    if not states:
        return None

    if operator == "AND":
        if all(state is True for state in states):
            return True

        if any(state is False for state in states):
            return False

        return None

    if operator == "OR":
        if any(state is True for state in states):
            return True

        if all(state is False for state in states):
            return False

        return None

    return None


def invert_state(state):
    if state is True:
        return False

    if state is False:
        return True

    return None


# ---------------------------------------------------------
# RECURSIVE NVD NODE EVALUATION
# ---------------------------------------------------------

def evaluate_node(node, observed_cpes):
    """Evaluate nested NVD nodes while preserving negation context."""

    if not isinstance(node, dict):
        return {
            "state": None,
            "criteria_results": [],
            "reason": "INVALID_NODE",
            "trace": {},
        }

    child_results = []

    for item in node.get("cpeMatch", []):
        child_results.append(
            evaluate_criterion(item, observed_cpes)
        )

    for child in node.get("nodes", []):
        child_results.append(
            evaluate_node(child, observed_cpes)
        )

    if not child_results:
        state = None
        reason = "EMPTY_NODE"

    else:
        operator = node.get("operator")

        if operator in ("AND", "OR"):
            state = combine_states(
                operator,
                [child["state"] for child in child_results]
            )
            reason = operator + "_EVALUATION"

        elif len(child_results) == 1:
            state = child_results[0]["state"]
            reason = "SINGLE_CHILD_WRAPPER"

        else:
            state = None
            reason = "MISSING_OPERATOR_WITH_MULTIPLE_CHILDREN"

    state_before_negation = state
    negated = node.get("negate") is True

    if negated:
        state = invert_state(state)
        reason += "_NEGATED"

    criteria_results = []

    for child in child_results:
        criteria_results.extend(
            child.get("criteria_results", [])
        )

        if "criteria" in child:
            criteria_results.append(child)

    # Toggle negation context for every criterion in this subtree.
    for item in criteria_results:
        if negated:
            item["negated_context"] = not item.get(
                "negated_context", False
            )
        else:
            item.setdefault("negated_context", False)

    trace = {
        "operator": node.get("operator", "SINGLE_CHILD_WRAPPER"),
        "negated": negated,
        "state_before_negation": (
            "TRUE" if state_before_negation is True
            else "FALSE" if state_before_negation is False
            else "UNKNOWN"
        ),
        "state": (
            "TRUE" if state is True
            else "FALSE" if state is False
            else "UNKNOWN"
        ),
        "reason": reason,
        "children": [
            child.get("trace", {
                "criteria": child.get("criteria", ""),
                "vulnerable": child.get("vulnerable"),
                "state": (
                    "TRUE" if child.get("state") is True
                    else "FALSE" if child.get("state") is False
                    else "UNKNOWN"
                ),
                "reason": child.get("reason", ""),
            })
            for child in child_results
        ],
    }

    return {
        "state": state,
        "criteria_results": criteria_results,
        "reason": reason,
        "trace": trace,
    }


# ---------------------------------------------------------
# EVALUATE COMPLETE CVE CONFIGURATION
# ---------------------------------------------------------

def evaluate_configurations(configurations, observed_cpes):
    """Evaluate all alternative NVD configurations."""

    if not configurations:
        return None, [], "NVD_CONFIGURATIONS_MISSING"

    evaluations = []

    for index, config in enumerate(configurations):
        result = evaluate_node(config, observed_cpes)

        evaluations.append({
            "configuration_index": index,
            "state": result["state"],
            "reason": result["reason"],
            "criteria_results": result["criteria_results"],
            "trace": result["trace"],
        })

    overall_state = combine_states(
        "OR",
        [item["state"] for item in evaluations]
    )

    return overall_state, evaluations, "CONFIGURATIONS_EVALUATED"


# ---------------------------------------------------------
# BUILD ONE IP-CVE RESULT
# ---------------------------------------------------------


def build_result(row, nvd_row):
    """Build a conservative IP-level CVE correlation result."""

    observed_cpes = split_cpes(row["cpe_observations"])

    base = {
        "ip_address": row["ip_address"],
        "company_ids": row["company_ids"],
        "company_names": row["company_names"],
        "cve_id": row["cve_id"],
        "observed_cpes": row["cpe_observations"],
    }

    if nvd_row is None:
        return {
            **base,
            "evidence_status": "NVD_DETAILS_MISSING",
            "configuration_state": "UNKNOWN",
            "matched_vulnerable_criteria": "",
            "matched_environment_criteria": "",
            "matched_environment_criteria_in_satisfied_configuration": "",
            "uncertain_criteria": "",
            "configuration_evaluation": "",
            "evidence_reason": "CVE_NOT_FOUND_IN_NVD_DATA",
            "cvss_score": "",
            "severity": "",
            "description": "",
        }

    try:
        configurations = json.loads(
            nvd_row["configurations_json"]
        )
    except (ValueError, TypeError):
        configurations = []

    overall_state, evaluations, reason = evaluate_configurations(
        configurations,
        observed_cpes
    )

    vulnerable_matches = []
    environment_matches = []
    environment_matches_in_satisfied_configuration = []
    uncertain_criteria = []

    candidate_config_found = False
    vulnerable_match_found = False

    for evaluation in evaluations:
        config_state = evaluation["state"]

        config_vulnerable_matches = []
        config_environment_matches = []
        config_uncertain = []

        for item in evaluation["criteria_results"]:

            # Ignore criteria inside an odd number of negated branches.
            if item.get("negated_context", False):
                continue

            is_vulnerable = item.get("vulnerable")

            if item["state"] is True:
                if is_vulnerable is True:
                    config_vulnerable_matches.append(item)

                elif is_vulnerable is False:
                    config_environment_matches.append(item)

            elif item["state"] is None:
                config_uncertain.append(item)

        vulnerable_matches.extend(config_vulnerable_matches)
        environment_matches.extend(config_environment_matches)

        if config_state is True:
            environment_matches_in_satisfied_configuration.extend(
                config_environment_matches
            )

        uncertain_criteria.extend(config_uncertain)

        if config_vulnerable_matches:
            vulnerable_match_found = True

        if config_state is True and config_vulnerable_matches:
            candidate_config_found = True

    if candidate_config_found:
        status = "CONFIGURATION_MATCH_CANDIDATE"
        evidence_reason = (
            "COMPLETE_CONFIGURATION_MATCH_WITH_VULNERABLE_CRITERION"
        )

    elif overall_state is False and vulnerable_match_found:
        status = "CONFIGURATION_NOT_SATISFIED"
        evidence_reason = (
            "VULNERABLE_CRITERION_MATCHED_BUT_CONFIGURATION_FAILED"
        )

    elif overall_state is None:
        status = "NEEDS_MANUAL_REVIEW"
        evidence_reason = (
            "CONFIGURATION_CONTAINS_UNRESOLVED_CONDITIONS"
        )

    elif vulnerable_match_found:
        status = "CONFIGURATION_NOT_SATISFIED"
        evidence_reason = "NO_COMPLETE_CONFIGURATION_MATCH"

    elif overall_state is False:
        status = "NO_MATCH"
        evidence_reason = "NO_MATCHING_VULNERABLE_CONFIGURATION"

    elif uncertain_criteria:
        status = "NEEDS_MANUAL_REVIEW"
        evidence_reason = "VERSION_OR_CPE_MATCH_UNCERTAIN"

    elif not observed_cpes:
        status = "NEEDS_MANUAL_REVIEW"
        evidence_reason = "NO_PARSEABLE_SHODAN_CPE_OBSERVATIONS"

    else:
        status = "NO_MATCH"
        evidence_reason = "NO_MATCHING_VULNERABLE_CONFIGURATION"

    def criteria_text(items):
        return " ; ".join(
            item.get("criteria", "") for item in items
        )

    configuration_summary = []

    for item in evaluations:
        configuration_summary.append({
            "configuration_index": item["configuration_index"],
            "state": (
                "TRUE" if item["state"] is True
                else "FALSE" if item["state"] is False
                else "UNKNOWN"
            ),
            "reason": item["reason"],
            "trace": item["trace"],
        })

    state_text = (
        "TRUE" if overall_state is True
        else "FALSE" if overall_state is False
        else "UNKNOWN"
    )

    return {
        **base,
        "evidence_status": status,
        "configuration_state": state_text,
        "matched_vulnerable_criteria": criteria_text(
            vulnerable_matches
        ),
        "matched_environment_criteria": criteria_text(
            environment_matches
        ),
        "matched_environment_criteria_in_satisfied_configuration": criteria_text(
            environment_matches_in_satisfied_configuration
        ),
        "uncertain_criteria": criteria_text(
            uncertain_criteria
        ),
        "configuration_evaluation": json.dumps(
            configuration_summary
        ),
        "evidence_reason": evidence_reason,
        "cvss_score": nvd_row["cvss_score"],
        "severity": nvd_row["severity"],
        "description": nvd_row["description"],
    }



# ---------------------------------------------------------
# MAIN EXECUTION
# ---------------------------------------------------------

def main():

    print("Loading Shodan CVE inventory...")
    shodan = pd.read_csv(
        SHODAN_FILE,
        dtype=str
    ).fillna("")

    print("Loading NVD CVE details...")
    nvd = pd.read_csv(
        NVD_FILE,
        dtype=str
    ).fillna("")

    # Validate required input columns.
    required_shodan = [
        "ip_address",
        "company_ids",
        "company_names",
        "cve_id",
        "cpe_observations",
    ]

    required_nvd = [
        "cve_id",
        "configurations_json",
        "cvss_score",
        "severity",
        "description",
    ]

    missing_shodan = [
        column for column in required_shodan
        if column not in shodan.columns
    ]

    missing_nvd = [
        column for column in required_nvd
        if column not in nvd.columns
    ]

    if missing_shodan:
        raise ValueError(
            f"Missing Shodan columns: {missing_shodan}"
        )

    if missing_nvd:
        raise ValueError(
            f"Missing NVD columns: {missing_nvd}"
        )

    # Ensure NVD CVE IDs are unique.
    if nvd["cve_id"].duplicated().any():
        raise ValueError(
            "Duplicate CVE IDs found in NVD input."
        )

    # Create CVE-to-NVD-record lookup.
    nvd_lookup = {
        row["cve_id"]: row
        for _, row in nvd.iterrows()
    }

    results = []

    print("Starting IP-CVE correlation...")

    for index, row in shodan.iterrows():

        cve_id = row["cve_id"]
        nvd_row = nvd_lookup.get(cve_id)

        result = build_result(
            row,
            nvd_row
        )

        results.append(result)

        if (index + 1) % 25 == 0:
            print(
                f"Processed {index + 1} "
                f"/ {len(shodan)} records"
            )

    # Convert results into a DataFrame.
    output = pd.DataFrame(results)

    # Ensure output directory exists.
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Save final correlation results.
    output.to_csv(
        OUTPUT_FILE,
        index=False,
        encoding="utf-8-sig"
    )

    print("\nIP-level CVE correlation completed.")
    print("Shodan CVE-IP input rows:", len(shodan))
    print("NVD CVE records:", len(nvd))
    print("Correlation output rows:", len(output))

    if not output.empty:
        print(
            "Unique IPs:",
            output["ip_address"].nunique()
        )

        print(
            "Unique CVEs:",
            output["cve_id"].nunique()
        )

        print("\nEvidence status counts:")
        print(
            output["evidence_status"]
            .value_counts(dropna=False)
            .to_string()
        )

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
