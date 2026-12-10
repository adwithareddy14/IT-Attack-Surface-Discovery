import requests

url = "https://api.ctlogs.dev/v1/subdomains/tcs.com"

try:
    first = requests.get(url, timeout=45)
    first.raise_for_status()
    first_data = first.json()

    cursor = first_data.get("next_cursor")

    print("FIRST PAGE:", len(first_data.get("rows", [])))
    print("HAS NEXT:", first_data.get("has_next"))

    if cursor:
        second = requests.get(
            url,
            params={"after": cursor},
            timeout=45
        )
        print("SECOND PAGE HTTP:", second.status_code)
        second.raise_for_status()

        second_data = second.json()

        print("SECOND PAGE RECORDS:", len(second_data.get("rows", [])))
        print("SECOND PAGE HAS NEXT:", second_data.get("has_next"))
    else:
        print("No second page available.")

except Exception as error:
    print("ERROR:", error)