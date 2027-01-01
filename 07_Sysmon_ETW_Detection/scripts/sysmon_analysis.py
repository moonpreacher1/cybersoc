"""
Parse a remote Sysmon EVTX log and detect process-injection activity that
maps to Atomic Red Team tests:

    T1055.001  DLL Injection       (mavinject.exe)
    T1055.004  APC Injection       (T1055.exe)
    T1055.012  Process Hollowing   (start-hollow)

The script counts relevant Sysmon Event IDs, correlates events to each test
by keyword and ProcessGuid, flags suspicious CreateRemoteThread / process
access / tamper events, and lists created DLL files.
"""
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

FILE = Path("logs/Sysmon_2026-11-22.evtx")
DATE = "2026-11-22"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

EVENTS = {
    1: "Process creation",
    8: "CreateRemoteThread",
    10: "Process access",
    11: "File create",
    25: "Process tampering"
}

TESTS = {
    "T1055.001": ("t1055.001", "mavinject.exe"),
    "T1055.004": ("t1055.004", "t1055.exe"),
    "T1055.012": ("t1055.012", "start-hollow")
}


def read_events():
    result = []

    with Evtx(str(FILE)) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())

                eid = int(root.findtext(
                    "e:System/e:EventID", namespaces=NS
                ))

                node = root.find("e:System/e:TimeCreated", NS)
                time = node.get("SystemTime", "")

                if not time.startswith(DATE):
                    continue

                data = {
                    x.get("Name", ""): x.text or ""
                    for x in root.findall("e:EventData/e:Data", NS)
                }

                result.append((eid, time, data))

            except (ET.ParseError, ValueError, TypeError, AttributeError):
                continue

    return result


def find_test(data):
    text = " ".join(data.values()).lower()

    for test, words in TESTS.items():
        if any(word in text for word in words):
            return test

    return None


def suspicious_access(value):
    try:
        access = int(value, 16)
        return bool(access & 0x20) and bool(access & 0x0A)
    except (ValueError, TypeError):
        return False


if not FILE.is_file():
    raise SystemExit(f"File not found: {FILE}")

sysmon = read_events()
counts = Counter(eid for eid, _, _ in sysmon)

print("SYSMON ANALYSIS")
print("Date:", DATE)
print("Total events:", len(sysmon))

for eid, name in EVENTS.items():
    print(f"Event ID {eid} ({name}): {counts[eid]}")


guids = {}

for eid, time, data in sysmon:
    if eid == 1:
        test = find_test(data)
        guid = data.get("ProcessGuid", "")

        if test and guid:
            guids[guid] = test

print("\nATOMIC RED TEAM")

for test in TESTS:
    related = []

    for eid, time, data in sysmon:
        if eid not in EVENTS:
            continue

        detected = find_test(data)

        if not detected:
            for key in ("SourceProcessGuid",
                        "ProcessGuid", "ParentProcessGuid"):
                guid = data.get(key, "")

                if guid in guids:
                    detected = guids[guid]
                    break

        if detected == test:
            related.append((eid, time, data))

    c = Counter(eid for eid, _, _ in related)

    print(f"\n--- {test} ---")
    print("Related events:", len(related))

    for eid, name in EVENTS.items():
        if c[eid]:
            print(f"Event ID {eid}: {c[eid]}")


print("\nINJECTION INDICATORS")

alerts = []

for eid, time, data in sysmon:
    if eid in (8, 25):
        alerts.append((eid, time, data))

    elif eid == 10 and suspicious_access(
        data.get("GrantedAccess", "")
    ):
        alerts.append((eid, time, data))

print("Potentially suspicious events:", len(alerts))

for eid, time, data in alerts[:20]:
    print(f"\nTime: {time}")
    print(f"Event ID: {eid} - {EVENTS[eid]}")
    print("Source:", data.get("SourceImage", ""))
    print("Source PID:", data.get("SourceProcessId", ""))
    print("Target:", data.get("TargetImage", data.get("Image", "")))
    print("Target PID:", data.get("TargetProcessId", ""))
    print("Function:", data.get("StartFunction", ""))
    print("Granted access:", data.get("GrantedAccess", ""))


print("\nDLL CREATION")

dll_events = [
    data for eid, time, data in sysmon
    if eid == 11
    and data.get("TargetFilename", "").lower().endswith(".dll")
]

print("DLLs created:", len(dll_events))

for data in dll_events[:10]:
    print("Process:", data.get("Image", ""))
    print("File:", data.get("TargetFilename", ""))


print("\nSUMMARY")
print("Total Sysmon events:", len(sysmon))
print("Process creations:", counts[1])
print("Remote threads:", counts[8])
print("Process accesses:", counts[10])
print("Potentially suspicious events:", len(alerts))
