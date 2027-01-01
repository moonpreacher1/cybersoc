# Lab 4 — Basic Dynamic Malware Analysis

## 4.1 Objective

Gain skills in dynamic analysis of executables and Microsoft Office documents.
Basic dynamic analysis: learn how to analyse a malware sample at runtime.

## 4.2 Procedure

Reference materials: Sysinternals (Process Explorer, Process Monitor, TCPView,
WinObj, AutoRuns), Noriben Malware Analysis Sandbox, MITRE ATT&CK.

* Analyse the samples from the list, determining spawned processes (Process
  Explorer, Process Monitor), C2 network connections (TCPView), synchronisation
  objects used to enforce a single running instance (WinObj), and persistence
  methods (Autoruns). Study behaviour with Noriben. Classify results against
  MITRE ATT&CK.

Reference materials: hollows_hunter, Wireshark, NetworkMiner, FakeNet-NG.

* Analyse the samples, determining injection methods into system processes
  (hollows_hunter) and what data is sent to the C2 (Wireshark, NetworkMiner).
  Study network activity with FakeNet-NG or INetSim.

Reference materials: x64dbg, ScyllaHide/TitanHide, WinDbg, psxview.

* Analyse the samples in a debugger (x64dbg, WinDbg). Study anti-debugging
  methods, locate the C2 connection settings in process memory, and compare with
  the dynamic-analysis results. Study process-masking techniques by comparing
  process lists against the documented structures (live kernel mode).

Reference materials: Advanced VBA Macros Attack & Defence, ViperMonkey, vhook.

* Analyse the malicious Office documents; determine the delivery and persistence
  mechanism.

## 4.3 Tasks

1. Analyse the Windows EXE, DLL and Microsoft Office DOC samples per variant.

---

## Work Log

### Sample `8a9f45e8.exe`

After launch, the following processes appeared:

![](media/image1.png)

And this tree:

![](media/image2.png)

After which they all terminated and the file deleted itself from the machine.
The sample launches a component to run a script; `mshta` is used to run HTML
applications, so it presumably runs a JS/VB script.

Synchronisation objects:

![](media/image3.png)

Autoruns showed no new entries.

**Noriben analysis**

![](media/image4.png)

After launch there is a DNS cache flush. The script is copied from the temp
folder (same SHA-256):

![](media/image5.png)

Persistence via a scheduled task is also visible:

![](media/image6.png)

Found only `moon.mdf`, converted it to `.txt`. On opening, it contained over
40,000 lines of code — a remote-access script with a domain present (a TLD
search revealed a `.ru`).

![](media/image7.png)

`destruction.maizuko.ru`:

![](media/image8.png)

This site has appeared in malware-analysis research.

**Techniques**

* [T1218.005 — Mshta](https://attack.mitre.org/techniques/T1218/005/)
* [T1059.005 — Visual Basic](https://attack.mitre.org/techniques/T1059/005/)
* [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
* [T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)

![](media/image9.png)
![](media/image10.png)

(Belongs to the same family as the next sample.)

**hollows_hunter** (nothing detected):

![](media/image11.png)

**Wireshark** — detected the connection attempt to the domain:

![](media/image12.png)

**FakeNet-NG:**

![](media/image13.png)

### Sample `74cb6c.exe`

After launch:

![](media/image14.png)

And persistence:

![](media/image15.png)

Full tree:

![](media/image16.png)

After launch it removed itself from the startup folder. A script was persisted:

![](media/image17.png)

Synchronisation:

![](media/image18.png)

A VBS script was launched:

![](media/image19.png)

The file did not exist at its directory — it was moved or deleted, with no log
record. The last process simply indicates its closure.

**Noriben analysis**

![](media/image20.png)
![](media/image21.png)

This also explains why the file was not found:

![](media/image22.png)

The most interesting part:

![](media/image23.png)

First a `ping` checks network access, then the script is created and copied.

```
[CreateProcess] WScript.exe:1804 > "%WinDir%\System32\schtasks.exe /CREATE
/sc minute /mo 11 /tn deepmost /tr wscript.exe %Public%\deep-naked\deepmost.fly
counteract /create //b /criminal //e:VBScript /cracker counteract /F"
[Child PID: 5060]
```

This creates a scheduled task `deepmost` that runs the script every 11 minutes.
Persistence is also visible:

![](media/image24.png)

Opening the file shows VBScript referencing a domain:

![](media/image25.png)

`deepmost.fly` is a malicious component used in coordinated attacks against
Ukrainian government institutions, part of malware attributed to the Gamaredon
group (a.k.a. Primitive Bear / Actinium / Trident Ursa). The domain is currently
unavailable; per NCCC recommendations, the provider restricts access to the
following resources:

![](media/image26.png)
![](media/image27.png)

**Techniques**

* [T1059.003 — Windows Command Shell](https://attack.mitre.org/techniques/T1059/003)
* [T1059.005 — Visual Basic](https://attack.mitre.org/techniques/T1059/005)
* [T1070.004 — File Deletion](https://attack.mitre.org/techniques/T1070/004/)
* [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
* [T1082 — System Information Discovery](https://attack.mitre.org/techniques/T1082/)

**hollows_hunter** (nothing detected):

![](media/image28.png)

**Wireshark:**

![](media/image29.png)

First a ping to Google, then a reference to another domain,
`deerflys.gortomalo.ru` — a known IoC linked to Gamaredon (a.k.a. UAC-0010). So
this sample belongs to the same group.

**FakeNet-NG:**

![](media/image30.png)

### Sample `d644f835.exe`

![](media/image31.png)

It creates no child processes, but a new folder appeared in the samples folder:

![](media/image32.png)

Containing this file:

![](media/image33.png)

This executable creates the folder:

![](media/image34.png)

After analysis:

![](media/image35.png)
![](media/image36.png)

This may be an encrypted malware configuration, a compressed block, or data in a
proprietary binary format.

Synchronisation:

![](media/image37.png)

**Noriben analysis**

![](media/image38.png)

The creation of the file is visible:

![](media/image39.png)

Registry changes are present:

![](media/image40.png)

With no further information, decompiled it in Ghidra. Searching for strings:

![](media/image41.png)

**Remcos** (Remote Control and Surveillance) is a commercial RAT for Windows by
Breaking Security, officially sold as legitimate administration software but
actively abused as malware.

![](media/image42.png)

The users reference the domain `avastupdate.con-ip.com` — a malicious domain
masquerading as Avast's official update servers.

Only verified VirusTotal accounts were considered (a legitimate auto-reply bot
from its own domain), since phishing accounts can lower the community score.

* [T1112 — Modify Registry](https://attack.mitre.org/techniques/T1112/)
* [T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)

**hollows_hunter** — sees the sample but found nothing suspicious:

![](media/image43.png)

**Wireshark** — confirms the suspicion about the domain, matching the VirusTotal
user's:

![](media/image44.png)

**FakeNet-NG:**

![](media/image45.png)

### Sample `39acb5c8.exe`

After launch, this tree:

![](media/image46.png)

It closes immediately. In Process Monitor:

![](media/image47.png)

This file persisted. `WerFault.exe` is the standard Windows Error Reporting
component, so the sample may be crashing deliberately for obfuscation.

Synchronisation:

![](media/image48.png)

**Noriben analysis**

![](media/image49.png)
![](media/image50.png)
![](media/image51.png)

The process crashed with code `0xC0000005` (Access Violation); no network
activity was recorded.

![](media/image52.png)

VirusTotal gives the corresponding results:

![](media/image53.png)

The crash is likely related to the analysis environment (VirusTotal confirms the
sample is malicious).

### Debugger Analysis

Because of issues enabling LCM, memory dumps were taken to the host machine and
the files analysed there.

#### `8a9f45e8.exe`

**x32dbg** — copying of the file into an HTA file, and its execution:

![](media/image54.png)
![](media/image55.png)

**WinDbg** — link check:

![](media/image56.png)
![](media/image57.png)

Both back-links point to `ffffc4066d787508`, corresponding to the
`ActiveProcessLinks` field; no signs of process hiding by unlinking from the
kernel active-process list.

**Volatility:**

![](media/image58.png)
![](media/image59.png)
![](media/image60.png)

No hiding detected; results match WinDbg. The parent of `mshta.exe` is
`8a9f45e8.exe`. Both processes are present in the standard active-process list
and among the EPROCESS structures in memory.

#### `74cb6c1.exe`

**x32dbg** — file creation and script launch:

![](media/image61.png)
![](media/image62.png)

**WinDbg** — the process is present in the dump:

![](media/image63.png)
![](media/image64.png)

No hiding via `ActiveProcessLinks` tampering detected.

**Volatility:**

```
vol -f ./memory.dmp windows.malware.psxview.PsXView | tee psxview.txt
```

![](media/image65.png)

The process is detected by all methods; no hiding.

#### `d644f835.exe`

**x32dbg** — the domain and child-process-creation functions are visible; found
by setting breakpoints on them:

![](media/image66.png)
![](media/image67.png)

**WinDbg** — the process is visible:

![](media/image68.png)
![](media/image69.png)

Both links point to `ffffc4066c6ce508`, corresponding to `ActiveProcessLinks`.

**Volatility:**

![](media/image70.png)

No hiding via removal from active processes detected.

### Malicious Office Document Analysis

Type check:

![](media/image71.png)

Checking for macros:

![](media/image72.png)
![](media/image73.png)
![](media/image74.png)

Via **ViperMonkey:**

![](media/image75.png)

File-system operations, file execution, auto-run and decoding are visible.

![](media/image76.png)

The macro reads encoded data from the document `Comments` property and decodes
it with a `Base64Decode` function.

![](media/image77.png)

The next one is analogous:

![](media/image78.png)

---

## Conclusion

Four executables and malicious Office documents were analysed at runtime.
`8a9f45e8` and `74cb6c1c` are Gamaredon-linked droppers using `mshta`/VBScript
and 11-minute scheduled tasks reaching `.ru` C2 domains; `d644f835` is Remcos
RAT with registry persistence and the `avastupdate.con-ip.com` C2; `39acb5c8`
(GandCrab) crashes deliberately under analysis. Debugger and Volatility
(psxview) checks showed no active-process-list tampering, and ViperMonkey
revealed a Base64-in-Comments macro delivery mechanism in the documents.
