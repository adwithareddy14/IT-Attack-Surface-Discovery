import pandas as pd
import dns.resolver

data = pd.read_csv("data/raw/ct_subdomains.csv")

resolver = dns.resolver.Resolver()
resolver.timeout = 3
resolver.lifetime = 5

for name in data["subdomain"].head(5):
    print(f"\n{name}")

    for record_type in ["A", "AAAA", "CNAME"]:
        try:
            answers = resolver.resolve(name, record_type)
            values = [answer.to_text() for answer in answers]
            print(f"  {record_type}: {values}")

        except dns.resolver.NoAnswer:
            print(f"  {record_type}: NO_RECORD")

        except dns.resolver.NXDOMAIN:
            print("  Domain: NXDOMAIN")
            break

        except Exception as error:
            print(f"  {record_type}: {type(error).__name__}")