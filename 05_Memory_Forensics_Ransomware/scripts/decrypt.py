"""
Decrypt the two RSA blocks inside the GandCrab key container using the
FBI-published master private key (fbi_master_key.bin).

Each decrypted block is PKCS#1 v1.5 padded; the payload of block 1 is the
Salsa20 key and block 2 is the Salsa20 nonce that protect the victim's
private RSA key blob.
"""
from pathlib import Path

folder = Path("keys/memory_03")

blob = (folder / "fbi_master_key.bin").read_bytes()
n = int.from_bytes(blob[20:276], "little")
p = int.from_bytes(blob[276:404], "little")
q = int.from_bytes(blob[404:532], "little")
d = int.from_bytes(blob[916:1172], "little")

print("RSA KEY CHECK")
print("RSA2:", blob[8:12] == b"RSA2")
print("RSA-2048:", int.from_bytes(blob[12:16], "little") == 2048)
print("p * q = n:", p * q == n)

for i in (1, 2):
    block = (folder / f"rsa_block_{i}.bin").read_bytes()

    c = int.from_bytes(block, "little")
    decrypted = pow(c, d, n).to_bytes(256, "big")
    separator = decrypted.find(b"\x00", 2)
    valid = decrypted.startswith(b"\x00\x02") and separator >= 10

    print(f"\nRSA BLOCK {i}")
    print("VALID PKCS#1 v1.5:", valid)

    if valid:
        data = decrypted[separator + 1:]
        (folder / f"rsa_decrypted_{i}.bin").write_bytes(data)

        print("Decrypted size:", len(data))
        print("Decrypted data:", data.hex(" "))
