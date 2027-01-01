"""
Look up the SHA-256 of each PE sample in VirusTotal (vt-py) and print the
last-analysis verdict counts.

Set your VirusTotal API key in the VT_API_KEY environment variable.
"""
from pathlib import Path
import os
import hashlib
import vt

folder = Path("PE")

files = [
    "4b95703f", "06d75de3", "8a9f45e8",
    "39acb5c8", "74cb6c1c", "d644f835"
]

api_key = os.environ["VT_API_KEY"]

with vt.Client(api_key) as client:
    for i, name in enumerate(files):
        path = folder / name
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()

        print(f"\n=== {name} ===")
        print("SHA-256:", sha256)

        try:
            result = client.get_object(f"/files/{sha256}")
            stats = result.last_analysis_stats

            print("Malicious:", stats.get("malicious", 0))
            print("Suspicious:", stats.get("suspicious", 0))
            print("Undetected:", stats.get("undetected", 0))
            print("Harmless:", stats.get("harmless", 0))

        except Exception as e:
            print("Error or file not found:", e)
