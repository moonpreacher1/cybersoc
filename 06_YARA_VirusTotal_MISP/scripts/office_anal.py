"""
Detect phishing "enable macros" lure images embedded in Microsoft Office
documents.

Images are extracted from OOXML (zip), OLE2 and RTF containers, then run
through Tesseract OCR; the recognised text is matched against a list of
typical phishing phrases.
"""
from pathlib import Path
from io import BytesIO
import zipfile
import olefile
import re

from tika import parser
from PIL import Image, ImageOps
import pytesseract

folder = Path("Office")
files = ["2b6004fe", "2f9081c8", "4b7e16b9", "7c5589ef"]

keywords = [
    "enable macros",
    "enable content",
    "enable editing",
    "macros must be enabled"
]


def get_images(path):
    images = []

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zip:
            for name in zip.namelist():
                if name.lower().endswith((".png", ".jpg", ".jpeg", ".bmp")):
                    images.append((name, zip.read(name)))

    elif olefile.isOleFile(str(path)):
        with olefile.OleFileIO(str(path)) as ole:
            for name in ole.listdir():
                data = ole.openstream(name).read()
                for magic in (b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n"):
                    pos = data.find(magic)
                    if pos >= 0:
                        images.append(("/".join(name), data[pos:]))
                        break

    else:
        data = path.read_bytes()
        if data.lstrip().startswith(b"{\\rtf"):
            for i, block in enumerate(re.findall(rb"\\pict\b(.*?)\}", data, re.S)):
                chunks = re.findall(rb"(?:[0-9a-fA-F]{2}\s*){50,}", block)
                if chunks:
                    raw = re.sub(rb"\s+", b"", max(chunks, key=len))
                    images.append((f"RTF_{i}", bytes.fromhex(raw.decode())))

    return images


for filename in files:
    path = folder / filename
    print(f"\n=== Analysis of {filename} ===")

    try:
        text = parser.from_file(str(path)).get("content") or ""
        print("Text length:", len(text))
    except Exception as e:
        print("Tika error:", e)

    try:
        images = get_images(path)
    except Exception as e:
        print("Extraction error:", e)
        images = []

    print("Images:", len(images))
    found = False

    for name, data in images:
        try:
            img = Image.open(BytesIO(data)).convert("L")
            img = ImageOps.autocontrast(img)
            img = img.resize((img.width * 3, img.height * 3))

            text = pytesseract.image_to_string(img, lang="eng").lower()
            print("OCR:", " ".join(text.split())[:250])

            matches = [word for word in keywords if word in " ".join(text.split())]

            if matches:
                found = True
                print("Suspicious phrase:", ", ".join(matches))

        except Exception as e:
            print("OCR error:", name, e)

    print("Result:", "PHISHING DETECTED" if found else "NO MATCHES FOUND")
