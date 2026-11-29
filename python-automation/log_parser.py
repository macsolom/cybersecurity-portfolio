import re
from collections import Counter

# Threshold for flagging brute-force attempts
FAILED_THRESHOLD = 3

def analyze_auth_log(file_path):
    ip_pattern = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")
    failed_ips = []

    with open(file_path, "r") as log_file:
        for line in log_file:
            match = ip_pattern.search(line)
            if match:
                failed_ips.append(match.group(1))

    ip_counts = Counter(failed_ips)

    print("=== Failed Login Summary ===")
    for ip, count in ip_counts.items():
        status = "ALERT: Brute-force threshold exceeded" if count >= FAILED_THRESHOLD else "Monitor"
        print(f"IP: {ip:<15} | Failed Attempts: {count:<3} | Status: {status}")

if __name__ == "__main__":
    analyze_auth_log("sample_auth.log")
