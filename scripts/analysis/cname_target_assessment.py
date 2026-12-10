
import pandas as pd
import dns.resolver
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / "data/raw/dns_ip_observations.csv"
OUTPUT = ROOT / "data/processed/cname_target_assessment.csv"

TIMEOUT = 2
LIFETIME = 3

def assess_target(target):
    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT
    resolver.lifetime = LIFETIME

    results = {}

    for record_type in ["A", "AAAA"]:
        try:
            answers = resolver.resolve(target, record_type)
            results[record_type] = {
                "status": "success",
                "values": ";".join(a.to_text() for a in answers)
            }
        except dns.resolver.NXDOMAIN:
            results[record_type] = {"status": "nxdomain", "values": ""}
        except dns.resolver.NoAnswer:
            results[record_type] = {"status": "no_answer", "values": ""}
        except dns.resolver.NoNameservers:
            results[record_type] = {"status": "no_nameservers", "values": ""}
        except dns.resolver.LifetimeTimeout:
            results[record_type] = {"status": "timeout", "values": ""}
        except Exception as error:
            results[record_type] = {
                "status": type(error).__name__,
                "values": ""
            }

    statuses = [results[t]["status"] for t in ["A", "AAAA"]]

    if statuses == ["nxdomain", "nxdomain"]:
        assessment = "POTENTIAL_DANGLING_TARGET"
    elif "success" in statuses:
        assessment = "TARGET_RESOLVES"
    elif "timeout" in statuses or "no_nameservers" in statuses:
        assessment = "INCONCLUSIVE"
    elif statuses == ["no_answer", "no_answer"]:
        assessment = "NO_A_AAAA_RECORDS"
    else:
        assessment = "REQUIRES_REVIEW"

    return {
        "target_a_status": results["A"]["status"],
        "target_a_values": results["A"]["values"],
        "target_aaaa_status": results["AAAA"]["status"],
        "target_aaaa_values": results["AAAA"]["values"],
        "assessment": assessment,
        "checked_at_utc": datetime.now(timezone.utc).isoformat()
    }


def main():
    df = pd.read_csv(INPUT, dtype=str).fillna("")
    cname = df[
        (df["record_type"] == "CNAME") &
        (df["lookup_status"] == "success") &
        (df["record_value"].str.strip() != "")
    ].copy()

    cname["cname_target"] = cname["record_value"].str.strip().str.rstrip(".").str.lower()
    cname = cname.drop_duplicates(
        subset=["company_id", "subdomain", "cname_target"]
    )

    print("Successful CNAME observations:", len(cname))
    print("Unique company-subdomain-target pairs:", len(cname))

    cache = {}
    rows = []

    for index, row in enumerate(cname.itertuples(index=False), start=1):
        target = row.cname_target

        if target not in cache:
            cache[target] = assess_target(target)

        rows.append({
            "company_id": row.company_id,
            "company_name": row.company_name,
            "root_domain": row.root_domain,
            "subdomain": row.subdomain,
            "cname_target": target,
            **cache[target]
        })

        if index % 50 == 0:
            print(f"Processed {index}/{len(cname)} observations")

    output = pd.DataFrame(rows)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    output.to_csv(OUTPUT, index=False)

    print("\nAssessment completed.")
    print("Rows:", len(output))
    print("Companies:", output["company_id"].nunique())
    print("\nAssessment summary:")
    print(output["assessment"].value_counts().to_string())
    print("\nOutput:", OUTPUT)


if __name__ == "__main__":
    main()
