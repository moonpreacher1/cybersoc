# Lab 7 — Threat Analysis in a Target System

## 7.1 Objective

Gain skills in using ETW to detect malware.

## 7.2 Procedure

Reference materials: Sysmon, MSTIC Sysmon Resources, ThreatHunter-Playbook,
sysmon-modular, Windows Defender Exploit Guard events, Atomic Red Team.

* Deploy Sysmon in the test system from Lab 1, configure WDEG event handling and
  event-log forwarding to another system. Verify with Invoke-AtomicRedTeam.

Reference materials: pywin32 win32evtlog, python-evtx.

* Develop a Python 3 script that processes events from a remote system and
  detects process injection (Atomic Red Team tests T1055, T1055.001 DLL
  Injection, T1055.004 APC, T1055.012 Process Hollowing).

Reference materials: Metasploit (windows/meterpreter/reverse_https), Veil,
Windows Process Injection, The C2 Matrix.

* Build a remote-control sample in Metasploit (Meterpreter payload, exe-small
  template). Run it in the Sysmon-instrumented system. Analyse the events when
  the sample is detected by antivirus (Windows Security).
* Add obfuscation (Veil), replace the payload with downloading and running a C2
  of your choice (C2 Matrix examples). Analyse the events at launch.
* Examine process-injection indicators not covered by the Atomic Red Team tests.

## 7.3 Tasks

1. Obtain an executable that is not detected by Windows Security; assess other
   antivirus reactions in VirusTotal.
2. (advanced) Add Sigma-rule support to the event-analysis script.
3. (advanced) Model an active MITM attack on the analysis system (scapy ARP
   spoofing, mitmproxy TCP proxy, Impacket) and tamper with the events that lead
   to injection detection.

## Scripts

| Script | Purpose |
|--------|---------|
| [`scripts/sysmon_analysis.py`](scripts/sysmon_analysis.py) | Parse a remote Sysmon EVTX log and detect T1055.001/.004/.012 process injection (event counts, ATT&CK correlation by keyword + ProcessGuid, suspicious CreateRemoteThread / access / tamper events, DLL creation) |

---

## Work Log

Installed Sysmon and a config for it.

![](media/image1.png)
![](media/image2.png)

Checked the service state — active. Its own log is visible in Event Viewer.

![](media/image3.png)

Verified the Atomic Red Team installation.

![](media/image4.png)

Installed and verified the test definitions.

![](media/image5.png)

All three are present (taken from task 2).

### Test 1 — T1055.001

![](media/image6.png)
![](media/image7.png)
![](media/image8.png)
![](media/image9.png)

The test finished with `Exit code: 0`, indicating the test command completed
successfully. The log showed events recording the launch of `mavinject.exe` and
`Notepad.exe`.

### Test 2 — T1055.004

![](media/image10.png)
![](media/image11.png)
![](media/image12.png)
![](media/image13.png)

The Sysmon log recorded Event ID 8 (CreateRemoteThread) for the creation of a
remote thread by `T1055.exe` — evidence of process injection.

### Test 3 — T1055.012

![](media/image14.png)
![](media/image15.png)
![](media/image16.png)
![](media/image17.png)
![](media/image18.png)

Detected process creation for `powershell` and `notepad.exe`, plus Event ID 11
(File Create) recording the creation of a temporary DLL by `csc.exe`.

**Summary:** For the first two tests, Sysmon recorded remote-thread creation
(Event ID 8) indicating injection. For the third test, process-creation (Event
ID 1) and DLL-file (Event ID 11) events were detected.

### Script

Moved all the logs to Kali.

![](media/image19.png)

Wrote the script referencing these logs.

![](media/image20.png)

Imports, path configuration, a dictionary of Sysmon event types, and a
dictionary of tests with keywords.

![](media/image21.png)

The function opens the log, reads all records, extracts the Event ID, time and
data from each, builds a dictionary and appends it; returns a list.

![](media/image22.png)

Classifies events by the three Atomic Red Team techniques using keyword search.

![](media/image23.png)

Checks one process's access rights to another to determine whether they indicate
injection.

![](media/image24.png)

Checks for the Sysmon log, reads and counts events by Event ID, then identifies
processes related to the Atomic Red Team tests and stores their ProcessGuid for
further analysis.

![](media/image25.png)

Correlates events, determines their membership in the three tests by keyword and
ProcessGuid, then counts and prints the number of related events of each type.

![](media/image26.png)

Searches for potentially suspicious Sysmon events by Event ID 8, 10 and 25,
checks process-access rights, and outputs information about injection
indicators. It also searches for Event ID 11 events related to DLL creation.

Execution result:

![](media/image27.png)
![](media/image28.png)

The script processed 593 Sysmon events, of which 145 were Event ID 1, three were
Event ID 8 and 282 were Event ID 11. It identified 54 events related to the three
Atomic Red Team tests and three potentially suspicious remote-thread-creation
events — i.e. it detected signs of process injection.

### Meterpreter

Generated the file with the address of the Kali NAT adapter, port 8443 (HTTPS).

![](media/image29.png)
![](media/image30.png)

After transfer, Defender locked it.

![](media/image31.png)
![](media/image32.png)
![](media/image33.png)
![](media/image34.png)

Event ID 1116 detected the threat with the corresponding name, severity level
Severe, source Internet. Event ID 1117 shows Defender's reaction — quarantine.

### Veil

Installed, configured and ran the file.

![](media/image35.png)
![](media/image36.png)

After launch:

![](media/image37.png)
![](media/image38.png)

The connection succeeded, but during the exchange Defender quarantined it — also
visible in Event Viewer.

![](media/image39.png)
![](media/image40.png)

### C2 framework

From the C2 Matrix, chose **Sliver**.

![](media/image41.png)

Generated a payload, port 9443, an `.exe` of arm64 architecture.

![](media/image42.png)
![](media/image43.png)

Defender would not even let it install. Tried another payload, obfuscated via a
Go module — Sliver built a binary, obfuscated, port 9443, amd64, shellcode
format.

![](media/image44.png)
![](media/image45.png)
![](media/image46.png)

The file was still deleted after dynamic analysis.

![](media/image47.png)
![](media/image48.png)
![](media/image49.png)

Tried another framework — started the server and client.

![](media/image50.png)

Set this payload configuration:

![](media/image51.png)
![](media/image52.png)
![](media/image53.png)

Installed on the target system.

![](media/image54.png)

The listener saw the event.

![](media/image55.png)
![](media/image56.png)

Entered commands; the antivirus was still running.

![](media/image57.png)

After some time it blocked the connection anyway.

![](media/image58.png)
![](media/image59.png)

The connection existed but was then blocked. All the frameworks are detected by
the antivirus — the standard payloads are detected because their code is already
in the AV signature databases.

### Injection indicators not tested by Atomic Red Team

Windows Process Injection is the insertion of foreign code into another process's
memory and its subsequent execution. In the logs these are Event ID 8 and 10.
The main indicators are suspicious memory access, data writes, and remote-thread
creation.

![](media/image60.png)

From the official repo, the following techniques (not used here) are also
available:

1. **T1055.002 — PE Injection.** Injecting executable PE code into another
   process's memory. Detection: Sysmon Event ID 8 and 10.
2. **T1055.003 — Thread Execution Hijacking.** Hijacking an existing process
   thread and altering its execution. Detection: Sysmon Event ID 10, monitoring
   `SuspendThread` and `SetThreadContext`.
3. **T1055.015 — ListPlanting.** Executing foreign code via the Windows
   `SysListView32` UI element. Detection: monitoring `LVM_SORTITEMS` messages
   and process-memory analysis; Sysmon has no dedicated Event ID for it.

---

## Conclusion

Sysmon was deployed and validated with Atomic Red Team tests for T1055.001/.004/
.012, with Event IDs 8 and 11 confirming injection. A Python EVTX analyser
processed 593 events and flagged the injection activity automatically. Meterpreter,
Veil-obfuscated and Sliver/C2 payloads were all ultimately detected and
quarantined by Windows Defender, since their standard code is already in AV
signature databases, and additional PE-injection / thread-hijacking / ListPlanting
techniques were reviewed.
