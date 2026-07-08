import csv
import json
import os
import sys
import time
from ipaddress import ip_address, ip_network

import requests
from dotenv import load_dotenv

BASE_URL = "https://api.abuseipdb.com/api/v2"


def get_api_key() -> str:
    """Retrieve API key from ABUSEIPDB_API_KEY environment variable."""
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        print("Error: ABUSEIPDB_API_KEY environment variable not set.")
        sys.exit(1)
    return key


def validate_and_expand(lines: list[str]) -> tuple[list[str], list[str]]:
    """Validate raw lines, expand subnets and keep only global IPs.
    Returns (valid_ips, error_messages).
    """
    valid = []
    errors = []
    for i, line in enumerate(lines, start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            if "/" in text:
                net = ip_network(text, strict=False)
                hosts = [str(ip) for ip in net.hosts()]
                non_global = [ip for ip in hosts if not ip_address(ip).is_global]
                if non_global:
                    preview = ", ".join(non_global[:3])
                    suffix = "..." if len(non_global) > 3 else ""
                    errors.append(
                        f"Line {i}: subnet contains non‑global IPs "
                        f"({preview}{suffix}), skipped"
                    )
                    continue
                valid.extend(hosts)
            else:
                ip = ip_address(text)
                if not ip.is_global:
                    errors.append(f"Line {i}: {text} is not a global IP, skipped")
                    continue
                valid.append(str(ip))
        except ValueError:
            errors.append(f"Line {i}: invalid format '{text}'")
    return valid, errors


def check_limits(api_key: str) -> tuple[int, int]:
    """Make one dummy check to read daily rate limits from response headers.
    Returns (total_limit, remaining_after_this_call).
    """
    url = f"{BASE_URL}/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": "8.8.8.8"}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 429:
            print("Daily rate limit exceeded. Cannot perform any checks.")
            sys.exit(1)
        response.raise_for_status()
    except requests.RequestException as e:
        print(f"Error fetching API limits: {e}")
        sys.exit(1)
    limit_total = int(response.headers.get("X-RateLimit-Limit", 0))
    remaining = int(response.headers.get("X-RateLimit-Remaining", 0))
    return limit_total, remaining


def check_ips(api_key: str, ips: list[str]) -> list[dict]:
    """Check IPs one by one and return list of reports."""
    url = f"{BASE_URL}/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    reports = []
    total = len(ips)

    for idx, ip in enumerate(ips, start=1):
        print(f"Checking {idx}/{total}: {ip}...", end=" ")
        params = {"ipAddress": ip}
        try:
            resp = requests.get(url, headers=headers, params=params, timeout=30)
            if resp.status_code == 429:
                print("rate limit hit, stopping.")
                break
            resp.raise_for_status()
            data = resp.json().get("data")
            if data is None:
                print("no data returned.")
            else:
                reports.append(data)
                print("OK")
        except requests.RequestException as e:
            print(f"error: {e}")
        time.sleep(0.6)
    return reports


def save_results_json(reports: list[dict], filepath: str) -> None:
    """Write aggregated reports to a JSON file."""
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2, ensure_ascii=False)
    print(f"JSON results saved to {filepath}")


def save_results_csv(reports: list[dict], filepath: str) -> None:
    """Write aggregated reports to a CSV file with selected fields."""
    fieldnames = [
        "ipAddress",
        "isWhitelisted",
        "abuseConfidenceScore",
        "usageType",
        "isp",
        "countryCode",
        "totalReports",
        "lastReportedAt",
    ]
    with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for report in reports:
            writer.writerow(report)
    print(f"CSV results saved to {filepath}")


def main() -> None:
    load_dotenv()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    input_file = os.path.join(script_dir, "check_ip_list.txt")

    if not os.path.isfile(input_file):
        print(f"Error: {input_file} not found.")
        sys.exit(1)

    with open(input_file, "r", encoding="utf-8") as f:
        lines = f.readlines()

    valid_ips, errors = validate_and_expand(lines)
    total = len(valid_ips)
    print(f"IPs prepared for check: {total}")
    if errors:
        print(f"Issues ({len(errors)}):")
        for err in errors:
            print(f"  {err}")

    if total == 0:
        print("No valid global IPs to check. Exiting.")
        sys.exit(0)

    api_key = get_api_key()
    print("Fetching daily limits (consumes 1 check)...")
    limit_total, remaining = check_limits(api_key)
    if limit_total == 0:
        print("Could not determine API limits. Exiting.")
        sys.exit(1)
    percent = (remaining / limit_total * 100) if limit_total else 0
    print(f"{remaining}/{limit_total} ({percent:.2f}%) available")

    if remaining >= total:
        print(f"Proceed with checking {total} IPs? (y/n): ", end="")
    else:
        print(
            f"Not enough checks remaining. "
            f"You need {total}, but only {remaining} left."
        )
        print(f"Send partial batch of {remaining} IPs? (y/n): ", end="")

    choice = input().strip().lower()
    if choice != "y":
        print("Operation cancelled.")
        sys.exit(0)

    ips_to_check = valid_ips[:remaining] if remaining < total else valid_ips
    reports = check_ips(api_key, ips_to_check)

    result_json = os.path.join(script_dir, "check_ip_result.txt")
    save_results_json(reports, result_json)

    result_csv = os.path.join(script_dir, "check_ip_result.csv")
    save_results_csv(reports, result_csv)

    print("\nPress Enter to close.")
    input()


if __name__ == "__main__":
    main()