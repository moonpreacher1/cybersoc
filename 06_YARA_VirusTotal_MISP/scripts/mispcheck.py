"""
Search the local MISP instance for the SHA-256 of each PE sample (PyMISP).

Set your MISP URL and API key in the MISP_URL / MISP_KEY environment
variables.
"""
from pathlib import Path
import os
import hashlib

from pymisp import PyMISP

MISP_URL = os.environ.get("MISP_URL", "http://localhost:8080")
PE_FOLDER = Path("PE")

files = [
    "4b95703f",
    "06d75de3",
    "8a9f45e8",
    "39acb5c8",
    "74cb6c1c",
    "d644f835"
]

api_key = os.environ["MISP_KEY"]

misp = PyMISP(
    MISP_URL,
    api_key,
    ssl=False,
    timeout=30
)
print("Connected to MISP:", misp.misp_instance_version)

for name in files:
    path = PE_FOLDER / name

    print(f"\n===== {name} =====")

    if not path.is_file():
        print("File not found")
        continue

    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
    print("SHA-256:", sha256)

    try:
        results = misp.search(
            controller="attributes",
            value=sha256,
            type_attribute="sha256",
            limit=100,
            pythonify=True
        )

        if not isinstance(results, list):
            print("MISP returned an unexpected response")
            continue

        if results:
            print("RESULT: FOUND")

            for attr in results:
                print("Event ID:", attr.event_id)
                print("Type:", attr.type)
                print("Value:", attr.value)
                print("To IDS:", attr.to_ids)

        else:
            print("RESULT: NOT FOUND")

    except Exception as e:
        print("Search error:", e)
