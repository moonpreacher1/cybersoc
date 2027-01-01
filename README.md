# cybersoc

Practical malware-analysis and SOC coursework — eight hands-on labs covering the
full analyst workflow: building an isolated analysis lab, static and dynamic
analysis, memory forensics, indicators of compromise, ETW/Sysmon threat
detection, and honeypots.

Each lab is in its own folder with an English write-up (`README.md`),
screenshots (`media/`) and, where applicable, the Python/YARA tooling used
(`scripts/`). GitHub renders each folder's `README.md` with the images inline.

| # | Lab | Focus & tooling | Scripts |
|---|-----|-----------------|:-------:|
| 01 | [Malware Lab Setup](01_Malware_Lab_Setup) | Isolated analysis environment — FLARE VM, Kali gateway, transparent Tor / OpenVPN | — |
| 02 | [Python Malware Analysis](02_Python_Malware_Analysis) | Python 3 for PE/PE+ parsing, OLE2 documents, NaCl C&C channel, WiFi OSINT geolocation | — |
| 03 | [Static Analysis](03_Static_Analysis) | Disk-image forensics — TSK, ClamAV, RegRipper persistence, strings/FLOSS, Ghidra | — |
| 04 | [Dynamic Analysis](04_Dynamic_Analysis) | Runtime analysis — Sysinternals, Noriben, Wireshark/FakeNet, x64dbg, Volatility, ViperMonkey | — |
| 05 | [Memory Forensics — Ransomware](05_Memory_Forensics_Ransomware) | Live GandCrab analysis — WinPmem, Volatility, RSA/Salsa20 key recovery & file decryption | 4 |
| 06 | [YARA · VirusTotal · MISP](06_YARA_VirusTotal_MISP) | Indicators of compromise — YARA signatures, OCR phishing detection, VirusTotal, MISP, Munin, Loki | 4 |
| 07 | [Sysmon / ETW Detection](07_Sysmon_ETW_Detection) | ETW threat detection — Sysmon, Atomic Red Team process-injection tests, EVTX analysis, Meterpreter/Veil/Sliver | 1 |
| 08 | [Honeypots](08_Honeypots) | Deception — Cowrie (SSH), mysql-honeypotd, GasPot (ICS), behavioural honeypot fingerprinting | 1 |

> **Scripts:** API keys, file paths and host addresses have been replaced with
> environment variables / placeholders — set them before running.
