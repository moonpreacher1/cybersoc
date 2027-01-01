# Lab 3 — Basic Static Malware Analysis

## 3.1 Objective

Gain skills in static analysis of malware on an infected system and of
Office-document delivery mechanisms. Basic static analysis: learn how to analyse
code without executing the malware sample.

## 3.2 Procedure

Reference materials: The Sleuth Kit (TSK), OSFMount, ClamAV / ClamWin,
RegRipper 3.0.

* Analyse the disk image of the infected system, determine the partition
  layout (Kali `fdisk`, `parted`, TSK), recover deleted files (TSK), and mount
  the file system (`mount -o loop,ro`).
* Analyse the infection with ClamAV `clamscan`, Windows Security (mount the
  image read-only with OSFMount) or another antivirus (e.g. Bitdefender). Find
  the malware executables.
* Analyse the persistence mechanism in the registry with RegRipper.

Reference materials: bulk_extractor, flare-floss.

* Analyse the text strings of the found malware sample with `strings`,
  bulk_extractor and flare-floss. Make an assumption about the C2 IP address.

Reference materials: pestudio, PE-bear, Exeinfo PE.

* Analyse the artefacts of the malware executable; make assumptions about the
  compiler used, the creation date/time, and the implemented functionality (pay
  attention to imported functions).

Reference materials: IDA Free, Ghidra.

* Using a disassembler and decompiler, analyse the persistence and C2
  interaction algorithms.

Reference materials: olevba, mraptor.

* Analyse the documents from the list and determine the payload-launch
  mechanism.

## 3.3 Tasks

1. Analyse the disk image of the infected system provided in class.
2. Analyse the Microsoft Office document samples per variant.

---

## Work Log

Stitched the archive together from all the files.

![](media/image1.png)

The resulting file is a system disk image, so unpacked it.

![](media/image2.png)

Enabled NBD and attached the VMDK to mount the image file as an ordinary
physical disk.

![](media/image3.png)
![](media/image4.png)

`-r` means read-only.

![](media/image5.png)

Obtained the image.

![](media/image6.png)

Used `fdisk` to print the disk and partition information.

![](media/image7.png)

Partition table:

![](media/image8.png)

In this case the primary partition starts at sector 2048.

File list:

![](media/image9.png)

Deleted files:

![](media/image10.png)

Mounted to the target folder (read-only flag):

![](media/image11.png)

Obtained the files:

![](media/image12.png)
![](media/image13.png)

Installed clamscan and updated the signature database.

![](media/image14.png)
![](media/image15.png)

Scanned the files.

![](media/image16.png)

Two files were found.

![](media/image17.png)
![](media/image18.png)

VirusTotal results —

`services.exe`:

![](media/image19.png)

`dControl.exe`:

![](media/image20.png)

Mounted the disk on Windows to check it with Defender. Unpacking:

![](media/image21.png)

Mounting:

![](media/image22.png)

Ran a custom Defender setup scoped to this disk only.

![](media/image23.png)

The scan surfaced two new files.

![](media/image24.png)
![](media/image25.png)

Found on Kali and on Windows respectively.

![](media/image26.png)
![](media/image27.png)
![](media/image28.png)

### Persistence in the registry (RegRipper)

Installed it and made a folder for the results.

![](media/image29.png)
![](media/image30.png)

Analysed the `System` hive and wrote the results to a separate text file.

![](media/image31.png)

Same for the others.

![](media/image32.png)
![](media/image33.png)
![](media/image34.png)

Searched for the persistence mechanism of the detected files.

![](media/image35.png)

The result shows `C:\Program Files (x86)\DefenderControl\dControl.exe`, i.e.
there is a registry record.

![](media/image36.png)

This file was excluded from Defender scanning. Similarly:

![](media/image37.png)

A persistence fragment is present here.

![](media/image38.png)

With auto-start — the system runs this file as a service. The sequence of
actions is therefore:

> `dControl` launch → change Defender exclusions → boot `service.exe` with Auto
> Start → `dControl` persistence.

Now for `ctfmon`:

![](media/image39.png)

```
UserInitMprLogonScript  c:\windows\system32\drivers\ctfmon.exe
**ALERT: UserInitMprLogonScript value found: c:\windows\system32\drivers\ctfmon.exe
```

This reveals another persistence mechanism: `UserInitMprLogonScript` is a value
in the user profile that the system can use to launch a program or script.
So: the user logs into Windows → this value is read → `C:\Windows\System32\
drivers\ctfmon.exe` runs.

### Analysing text strings

![](media/image40.png)

For `dControl`:

![](media/image41.png)

`services`:

![](media/image42.png)

`ctfmon`:

![](media/image43.png)

The flags cover the whole file, minimum length 5 characters, and search for
UTF-16LE Unicode strings typical of Windows. Running for each file:

![](media/image44.png)
![](media/image45.png)
![](media/image46.png)

Obtained a file for each.

![](media/image47.png)
![](media/image48.png)

For `ctfmon` there are indicators of network connections:

```
https://www.chiark.greenend.org.uk/~sgtatham/putty/
https://github.com/llvm/llvm-project/
http://schemas.microsoft.com/SMI/2005/WindowsSettings
http://schemas.microsoft.com/SMI/2016/WindowsSettings
```

and a handful of SSH strings (`openssh.com`, `putty.projects.tartarus.org`,
`libssh.org`, `ssh.com`), but no actual host IP.

For `dControl`:

```
url_histogram.txt: n=3 http://subca.ocsp-certum.com
url_histogram.txt: n=3 http://www.certum.pl/CPS0
url_histogram.txt: n=1 http://crl.certum.pl/ctnca.crl0k
...
```

These are digital-certificate data and an OCSP status server — no actual IP.

Ran floss:

![](media/image49.png)

After processing, a search for network indicators was performed. `ctfmon.exe`
contained many strings related to PuTTY, OpenSSH, SSH and network functions,
suggesting remote-connection functionality. No explicit C2 IP was found in the
static or decoded strings.

Now the file found by Defender:

![](media/image50.png)

Converted it to text, then to a binary.

![](media/image51.png)
![](media/image52.png)

After locating the `.conf` section and extracting it to a separate file: `dd`
reads the first 32 bytes of the configuration, which hold the server address,
and `tr -d '\000'` strips the null bytes.

![](media/image53.png)
![](media/image54.png)

The corresponding port, and the IP turns out to be Chinese:

![](media/image55.png)

### Detect It Easy

![](media/image56.png)
![](media/image57.png)
![](media/image58.png)
![](media/image59.png)
![](media/image60.png)
![](media/image61.png)

* `services` — a 64-bit PE written in Go; the timestamp was likely modified.
  The functions show records about writing, output, synchronisation, etc.
* `ctfmon` — a 64-bit C/C++ PE compiled with Microsoft Visual C/C++; the
  functions handle graphics operations and text output.
* `dControl` — a 32-bit C++ file compiled with Microsoft Visual Studio 2010;
  the functions indicate a network interface, e.g. `WININET.dll`.

### Disassembler / decompiler

Loaded the file into Ghidra.

![](media/image62.png)

Found the familiar string from earlier analysis in the functions.

![](media/image63.png)

The decompiler shows it:

![](media/image64.png)

Opens/creates a registry key → writes a value via `RegSetValueExA` → closes the
key via `RegCloseKey`.

![](media/image65.png)

The open function takes a specific key from
`HKCU\Software\SimonTatham\PuTTY\SshHostKeys`.

Via RegRipper:

![](media/image66.png)

The `UserInitMprLogonScript` value contains the path `C:\Windows\System32\
drivers\ctfmon.exe`, which auto-starts the suspicious file on user logon — a
persistence mechanism.

So PuTTY/SSH code capable of handling SSH host keys is present inside; there is
simply no specific saved key in the registry. A keyword search confirms the file
reads a registry parameter's value and has no hard-coded IP.

![](media/image67.png)
![](media/image68.png)

This function just reads the registry. Similarly for `PortNumber`, `Proxy*`.

### Document analysis

![](media/image69.png)
![](media/image70.png)

File `5742fd19` is RTF, so it needs separate analysis with `rtfobj`.

![](media/image71.png)
![](media/image72.png)
![](media/image73.png)
![](media/image74.png)
![](media/image75.png)

Analysis with mraptor and olevba found no VBA/XLM macros in the documents.

Detailed analysis of each:

![](media/image76.png)
![](media/image77.png)
![](media/image78.png)

Nothing.

![](media/image79.png)

`oleobj` found a relationship of type `attachedTemplate` pointing to the
external address `https://khaurl.com/YSSO8`.

Next:

![](media/image80.png)

There is a concrete embedded file.

![](media/image81.png)

An embedded OLE object was detected.

---

## Conclusion

The infected disk image was mounted read-only and scanned with ClamAV and
Windows Defender, surfacing `dControl.exe`, `services.exe` and a
`ctfmon.exe` dropper. RegRipper revealed two persistence mechanisms — a
Defender-exclusion + service auto-start chain and a `UserInitMprLogonScript`
logon script. String/floss/Ghidra analysis showed `ctfmon` embeds PuTTY/SSH
code, while the C2 address was recovered from the `.conf` section of the
Defender-flagged binary (a Chinese IP). The Office documents carried an external
`attachedTemplate` reference and an embedded OLE object rather than macros.
