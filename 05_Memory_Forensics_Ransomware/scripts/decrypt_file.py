"""
Decrypt a single file encrypted by GandCrab.

The recovered private RSA key (gandcrab_recovered.bin) is used to unwrap the
per-file Salsa20 key and nonce stored in the 540-byte footer, then the file
body is decrypted with Salsa20.
"""
from pathlib import Path
from Crypto.Cipher import Salsa20

folder = Path("keys/memory_03")
source = Path("encrypted/name.txt.jecxcvfyh")

data = source.read_bytes()
private = (folder / "gandcrab_recovered.bin").read_bytes()
n = int.from_bytes(private[20:276], "little")
d = int.from_bytes(private[916:1172], "little")
content = data[:-540]
footer = data[-540:]
rsa_key = footer[:256]
rsa_nonce = footer[256:512]


def decrypt_rsa(block):
    result = pow(int.from_bytes(block, "little"), d, n)
    padded = result.to_bytes(256, "big")

    assert padded.startswith(b"\x00\x02")
    pos = padded.index(b"\x00", 2)

    return padded[pos + 1:]


key = decrypt_rsa(rsa_key)[:32]
nonce = decrypt_rsa(rsa_nonce)[:8]

decrypted = Salsa20.new(key=key, nonce=nonce).decrypt(content)

output = source.parent / "name.txt.recovered"
output.write_bytes(decrypted)

print("Encrypted file:", len(data), "bytes")
print("Encrypted content:", len(content), "bytes")
print("Salsa20 key:", len(key), "bytes")
print("Salsa20 nonce:", len(nonce), "bytes")
print("Decrypted:", decrypted)
print("Saved:", output)
