"""
Verify that the recovered GandCrab private key matches the public RSA keys
found in the infected process memory dump.

The script reads the modulus/exponent from the recovered private blob and
compares them against candidate public keys at several offsets in the dump.
"""
from pathlib import Path

folder = Path("keys/memory_03")
private = (folder / "gandcrab_recovered.bin").read_bytes()
private_n = int.from_bytes(private[20:276], "little")
private_e = int.from_bytes(private[16:20], "little")
dump = Path("process/memory_03/pid.7408.dmp")
offsets = [0x388000, 0x395000, 0xc105e8]

with dump.open("rb") as f:
    for offset in offsets:
        f.seek(offset)
        public = f.read(276)
        public_n = int.from_bytes(public[20:276], "little")
        public_e = int.from_bytes(public[16:20], "little")
        print("\nOFFSET:", hex(offset))
        print("RSA bits:", int.from_bytes(public[12:16], "little"))
        print("RSA MODULUS MATCH:", private_n == public_n)
        print("RSA EXPONENT MATCH:", private_e == public_e)
