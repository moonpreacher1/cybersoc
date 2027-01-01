# Lab 5 — Memory Analysis of a System with Active Malware

## 5.1 Objective

Gain skills in analysing active malware on an infected system. Live malware
memory analysis: learn memory forensics for live malware analysis.

## 5.2 Procedure

Reference materials: Volatility 3 / 2, Volatility Workbench, WinPmem.

* Run a ransomware sample in the isolated environment (Lab 1). Take a RAM
  snapshot (WinPmem). Analyse it with Volatility, find the malware process,
  obtain the executable and a process memory dump. Study the executable via
  static analysis (Lab 3) and find the encryption algorithm. Find the encryption
  keys in the memory dump (for some crypto algorithms there are automation tools,
  e.g. for AES and RSA).
* Implement a Python 3 script that extracts the encryption keys from the memory
  snapshot (volatility3 loading, yarascan, reading process memory) and decrypts
  files in a given directory and its subdirectories (recursively).

## 5.3 Tasks

1. Analyse the samples per variant.

## Scripts

| Script | Purpose |
|--------|---------|
| [`scripts/decrypt.py`](scripts/decrypt.py) | Decrypt the two RSA blocks in the GandCrab container with the FBI master key; recover the Salsa20 key + nonce |
| [`scripts/recover.py`](scripts/recover.py) | Salsa20-decrypt the encrypted private-key blob into a CryptoAPI RSA2 private key |
| [`scripts/compare.py`](scripts/compare.py) | Verify the recovered private key matches the public RSA keys found in the process dump |
| [`scripts/decrypt_file.py`](scripts/decrypt_file.py) | Decrypt a victim file using the recovered private key (unwraps per-file Salsa20 key/nonce) |

---

## Work Log

Took sample `d622b3fa`.

![](media/image1.png)

It is 32-bit architecture.

![](media/image2.png)

Injected the DLL into Task Explorer (32-bit) and ran it. Encryption occurred and
the ransom note appeared.

![](media/image3.png)

**GandCrab v5.0.4** — a well-known ransomware strain from 2018–2019.

During file encryption, suspended the VM and took a memory snapshot.

![](media/image4.png)
![](media/image5.png)

Obtained the file:

![](media/image6.png)

Moved it to Kali and began analysis.

![](media/image7.png)
![](media/image8.png)

The dump was recognised.

![](media/image9.png)

Applied `psscan` for the processes.

![](media/image10.png)

The target DLL was found.

![](media/image11.png)

`malfind` found nothing, indicating the virus wiped its header information.

Extracted the DLL and the file dump to a separate directory.

![](media/image12.png)
![](media/image13.png)
![](media/image14.png)

Searching strings and imports shows patterns of the Salsa20 symmetric cipher and
imports of standard Windows API functions.

![](media/image15.png)

Found a match in the dump.

![](media/image16.png)

Built a YARA rule specifying both the public and private keys, based on the
Microsoft CryptoAPI key format.

![](media/image17.png)
![](media/image18.png)
![](media/image19.png)
![](media/image20.png)
![](media/image21.png)

Ran it against the full dump and the executable dump — nothing notable found.

Decompiled the DLL in Ghidra and examined the functions found via analysis.

![](media/image22.png)

The RSA key-generation code (with export allowed) is visible, along with the
creation and export calls.

![](media/image23.png)

There is also a key-destruction function.

![](media/image24.png)

Following the call chain, the program frees the allocated memory after creation
— likely why YARA could not find the private keys.

![](media/image25.png)
![](media/image26.png)

A function that zeroes memory, then a function that checks a registry key before
further processing of the crypto data.

![](media/image27.png)

Searching the registry keys from the function:

![](media/image28.png)

`Private` has a null value — the key may already have been cleared, so tried
creating a new dump earlier than the previous one.

![](media/image29.png)

Readability check — the dump reads fine.

![](media/image30.png)

Applied the same YARA rule.

![](media/image31.png)
![](media/image32.png)

Examined the process and dumped it.

![](media/image33.png)

Added a GandCrab YARA rule searching for the `GANDCRAB KEY` string.

![](media/image34.png)

Applied it to the process dump.

![](media/image35.png)

Found four matches at:

```
0x398012: $gandcrab
0x3991de: $gandcrab
0x3a5a90: $gandcrab
0x3a6c5c: $gandcrab
```

![](media/image36.png)

All four matches contain `GANDCRAB KEY` in UTF-16LE. Checked which memory regions
hold the markers.

![](media/image37.png)

The four markers are in two private read/write regions of Task Explorer.

![](media/image38.png)

Extracted the GandCrab memory regions.

![](media/image39.png)

Two data blocks were preserved in process memory: `GANDCRAB KEY` (an encoded
crypto container) and `PC DATA` (additional data tied to the infected system).

![](media/image40.png)

Extracted the container, decoded the text to binary into a separate file, and
examined its structure. Did the same for the other VAD region.

![](media/image41.png)

Compared them.

![](media/image42.png)

They are identical.

![](media/image43.png)

Moved the note and the encrypted file to Kali.

![](media/image44.png)
![](media/image45.png)

Wrote a script that reads the note, finds the Base64 block, decodes it and
compares it with the container — it matches.

![](media/image46.png)

Built a YARA rule with the first 16 bytes of the encrypted GandCrab container
obtained from the earlier memory analysis. Found two occurrences of the container
signature at offsets `0xc50d4000` and `0xc61af024`.

![](media/image47.png)

Copying them to a separate file and comparing gave a FULL MATCH, confirming
byte-for-byte identity with the previously recovered 1688-byte container.

The container structure is: a 4-byte header, two encrypted RSA blocks of 256
bytes each, and a 1172-byte block with the encrypted private RSA-key data.

Because the private key is additionally encrypted, used the master key published
online.

![](media/image48.png)

It was published by the FBI on 17 July 2019, after which the sellers closed the
corresponding forum thread.

![](media/image49.png)
![](media/image50.png)

Wrote it to a file.

![](media/image51.png)

Wrote a script ([`decrypt.py`](scripts/decrypt.py)) that, using this key,
decrypts the two blocks in the container.

![](media/image52.png)
![](media/image53.png)

`VALID PKCS#1 v1.5: True` confirms the structure of the decrypted data is
correct. Obtained 200 bytes of data from each block, saved to two `.bin` files.

![](media/image54.png)

Using the recovered keys, recovered the private-key block
([`recover.py`](scripts/recover.py)).

![](media/image55.png)

The structure is correct; the key length and exponent are visible.

![](media/image56.png)

A script ([`compare.py`](scripts/compare.py)) compared the recovered RSA-2048
private key with the public RSA keys found in the process dump. The result
confirms matching moduli and public exponents — the private key corresponds to
the public one.

![](media/image57.png)

Wrote a script ([`decrypt_file.py`](scripts/decrypt_file.py)) that recovers an
encrypted file using RSA-2048 and Salsa20: it uses the recovered private RSA key
to unwrap the per-file Salsa20 key and nonce from the footer blocks, then
decrypts the target file.

![](media/image58.png)

The content is identical to the original.

---

## Conclusion

A live GandCrab v5.0.4 infection was captured with WinPmem and analysed in
Volatility. The Salsa20 cipher and the CryptoAPI key container were identified
in the process memory (via YARA). Using the FBI-published master key, the two
wrapped RSA blocks were decrypted to recover the Salsa20 key/nonce, which
unwrapped the victim's RSA-2048 private key; the key was verified against the
public keys in the dump, and a victim file was successfully decrypted.
