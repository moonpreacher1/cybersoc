# Lab 6 — Indicators of Compromise

## 6.1 Objective

Gain skills in working with indicators of compromise.

## 6.2 Procedure

Reference materials: YARA and example signatures, Apache Tika, Tesseract-OCR.

* Analyse the PE EXE samples from the list. Build YARA signatures that account
  for the executable code at the entry point, Unicode (wide) strings, specific
  resources (`pe.resources`), code-section entropy (`math.entropy`) and hash
  (`hash.sha256`).
* Analyse the Microsoft Office document samples. Implement a Python 3 script
  that detects obfuscated samples by recognising a phishing "enable macros"
  image in the document. Use tika-python for analysis and pytesseract for OCR.
  Compare the results with Halogen signatures.

Reference materials: VirusTotal (API, vt-py), MISP (default feeds, PyMISP),
Munin.

* Implement a Python 3 script that searches the obtained hashes in VirusTotal
  (vt-py) and MISP feeds (PyMISP, default feeds). Compare with Munin.

Reference materials: YARA CLI, Volatility yarascan plugin, Loki, THOR Lite.

* Analyse the systems from Lab 1; assess the false-positive rate of the
  developed signatures on a clean system.

## 6.3 Tasks

1. Analyse the samples per variant.
2. (advanced) Implement a countermeasure to Halogen by re-encoding and adding
   noise to images embedded in Office documents.

## Scripts

| Script | Purpose |
|--------|---------|
| [`scripts/rules.yar`](scripts/rules.yar) | YARA rules per PE sample (entry point, wide strings, `pe.resources`, entropy, sha256) |
| [`scripts/office_anal.py`](scripts/office_anal.py) | OCR-based phishing "enable macros" image detector (Tika + pytesseract) |
| [`scripts/virustotalcheck.py`](scripts/virustotalcheck.py) | Look up sample SHA-256 in VirusTotal (vt-py) |
| [`scripts/mispcheck.py`](scripts/mispcheck.py) | Search sample SHA-256 in a local MISP instance (PyMISP) |

> **Note:** API keys in the scripts are read from environment variables
> (`VT_API_KEY`, `MISP_URL`, `MISP_KEY`) — set them before running.

---

## Work Log

Copied the samples into a separate folder and determined their types.

![](media/image1.png)
![](media/image2.png)

Analysed the entry point of these files with `pedis`.

![](media/image3.png)
![](media/image4.png)
![](media/image5.png)
![](media/image6.png)
![](media/image7.png)
![](media/image8.png)

* `8a9f45e8` and `74cb6c1c` — almost identical initial machine instructions,
  differing only in some address values.
* `d622b3fa` — a 64-bit DLL, so it uses the 64-bit registers `rbx` and `rsp`.

### Unicode strings

![](media/image9.png)
![](media/image10.png)
![](media/image11.png)
![](media/image12.png)
![](media/image13.png)
![](media/image14.png)

Conclusions:

* `8a9f45e8` and `74cb6c1c` — very similar characteristics (as with the entry
  point); both use 7-Zip components.
* `39acb5c8` — a GandCrab sample.
* `d644f835` — strings about a VBScript persistence mechanism.

![](media/image15.png)

* `4b95703f` — Process Explorer components.
* `06d75de3` — strings `Microsoft Word ClX`, `MIXEd 1.17b`, plus many Delphi and
  XML library messages.

### pe.resources

![](media/image16.png)
![](media/image17.png)
![](media/image18.png)
![](media/image19.png)
![](media/image20.png)
![](media/image21.png)

* `4b95703f` — various types including `RT_VERSION` and `RT_MANIFEST`.
* `06d75de3` — icons, dialogs, manifest and version info.
* `8a9f45e8`, `74cb6c1c` — identical resource counts: `RT_ICON`,
  `RT_GROUP_ICON`, `RT_VERSION`, `RT_MANIFEST`.
* `39acb5c8` — a single `RT_MANIFEST` resource (381 bytes).
* `d644f835` — several `RT_ICON`, one `RT_GROUP_ICON` and one `RT_RCDATA`
  containing `SETTINGS` data.

### Section entropy (math.entropy)

![](media/image22.png)
![](media/image23.png)

* `4b95703f`: `UPX1` entropy — 7.94094
* `06d75de3`: `.text` entropy — 6.56087
* `8a9f45e8`: `.text` entropy — 6.68288
* `39acb5c8`: `.text` entropy — 6.34022
* `74cb6c1c`: `.text` entropy — 6.69607
* `d644f835`: `.text` entropy — 6.61729

### hash.sha256

![](media/image24.png)

### YARA

Developed rules for the files (separate rules for each — see
[`scripts/rules.yar`](scripts/rules.yar)).

![](media/image25.png)
![](media/image26.png)
![](media/image27.png)
![](media/image28.png)
![](media/image29.png)
![](media/image30.png)
![](media/image31.png)
![](media/image32.png)

The rules matched for all samples:

* `4b95703f` — UPX-packed Process Explorer (`Process Explorer`, `Procexp.exe`).
* `06d75de3` — Delphi executable (`Microsoft Word ClX`, `MIXEd 1.17b`).
* `8a9f45e8` — 7-Zip SFX 1.6.0 (`RunProgram`, `AutoInstall`, `7-Zip SFX`).
* `39acb5c8` — GandCrab ransomware (`GandCrab!`, `ransom_id`,
  `GDCB-DECRYPT.txt`).
* `74cb6c1c` — 7-Zip SFX 1.6.2 (`AutoInstall`, `ExecuteFile`, `7-Zip SFX`).
* `d644f835` — VBScript indicators (`install.vbs`, `update.vbs`,
  `svchost.exe`).

### Office document analysis

![](media/image33.png)
![](media/image34.png)

Two of them contain macros.

![](media/image35.png)
![](media/image36.png)
![](media/image37.png)

The other two have no macros. Examining the structure with `unzip` revealed a
JPEG preview image.

![](media/image38.png)

Extracted and viewed it — both files contain an image of this kind:

![](media/image39.png)

This is a phishing pattern conditionally asking the user to enable macros to view
the document.

**Automated Python script** ([`scripts/office_anal.py`](scripts/office_anal.py))

![](media/image40.png)

Imported libraries: `zipfile` for extracting images from Word documents, `re`
for RTF handling, `tika` for text extraction, PIL for image pre-processing.

![](media/image41.png)

Extracts images of various formats into a list; the images are passed to PIL for
processing and then to Tesseract OCR to recognise phishing messages.

![](media/image42.png)

Automatically checks all documents, extracts text and images, recognises the
text in them, and determines whether characteristic phishing phrases are present.

Result:

![](media/image43.png)

The result matches the manual extraction — the image asks the user to enable
macros.

### Halogen check

Nothing was found from these files directly.

![](media/image44.png)

But when checking the already-extracted images, a match was found and a YARA
signature output.

![](media/image45.png)

### VirusTotal SHA-256 check

A script ([`scripts/virustotalcheck.py`](scripts/virustotalcheck.py)) with the
API key:

![](media/image46.png)

Output:

![](media/image47.png)

All files were detected as malicious; `39acb5c8` (GandCrab) had the most
detections.

### MISP

Brought up the server and downloaded a popular feed.

![](media/image48.png)

Created an API key and developed a script
([`scripts/mispcheck.py`](scripts/mispcheck.py)).

![](media/image49.png)
![](media/image50.png)

No matches were found.

### Comparison with Munin

![](media/image51.png)
![](media/image52.png)
![](media/image53.png)
![](media/image54.png)

Access to Malware Bazaar was closed (HTTP 410). The results matched the script's
— all files detected as malicious. MISP found nothing (the feed used contained
nothing).

The output also contained lines about comments:

```
COMMENTS: 8 USERS: vxunderground_0, JaffaCakes118, joesecurity, thor, thor,
CarlosCabal, VMRay, paul_melson
```

These were disregarded — they appear to be scanning-site bots that comment
whenever a sample appears in their database, and there are reports of such
comments being abused to lower community scores.

![](media/image55.png)
![](media/image56.png)

### Clean-system analysis (Lab 1)

![](media/image57.png)

Errors occurred due to system limits; of the files that could be scanned, no
matches were found.

**Loki:**

![](media/image58.png)
![](media/image59.png)

Updated signatures and ran a scan.

![](media/image60.png)

Result: `[NOTICE] Results: 0 alerts, 0 warnings, 2 notices` — nothing suspicious
detected.

---

## Conclusion

YARA signatures were built for six PE samples combining entry-point bytes, wide
strings, `pe.resources`, section entropy and SHA-256, and all matched correctly.
An OCR-based Python detector (Tika + pytesseract) flagged the "enable macros"
phishing lure images, matching Halogen. VirusTotal confirmed all samples as
malicious (GandCrab the highest), while the local MISP feed and Loki produced no
matches, and the clean system showed no false positives.
