"""
Recover the GandCrab private RSA key blob from memory dump artifacts.

The encrypted private-key blob is decrypted with Salsa20 using the key and
nonce recovered from the two RSA blocks (see decrypt.py). The resulting blob
is a Microsoft CryptoAPI RSA2 PRIVATEKEYBLOB.
"""
from pathlib import Path
from Crypto.Cipher import Salsa20

folder = Path("keys/memory_03")

key = (folder / "rsa_decrypted_1.bin").read_bytes()[:32]
nonce = (folder / "rsa_decrypted_2.bin").read_bytes()[:8]

encrypted = (folder / "encrypted_private_blob.bin").read_bytes()

private = Salsa20.new(key=key, nonce=nonce).decrypt(encrypted)

output = folder / "gandcrab_recovered.bin"
output.write_bytes(private)

n = int.from_bytes(private[20:276], "little")
p = int.from_bytes(private[276:404], "little")
q = int.from_bytes(private[404:532], "little")

print("Salsa20 key:", len(key), "bytes")
print("Salsa20 nonce:", len(nonce), "bytes")
print("RSA2:", private[8:12] == b"RSA2")
print("RSA bits:", int.from_bytes(private[12:16], "little"))
print("RSA exponent:", int.from_bytes(private[16:20], "little"))
print("p * q = n:", p * q == n)
