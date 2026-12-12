import re
from pathlib import Path

SHOP_SRC = Path("data/shop-scan/recovered/data/shop-scan/recovered/sources")
BANK_SRC = Path("data/bank-scan/recovered/data/bank-scan/recovered/sources")
SHOP_RES = Path("data/shop-scan/recovered/data/shop-scan/recovered/resources")
BANK_RES = Path("data/bank-scan/recovered/data/bank-scan/recovered/resources")


def java_files(src: Path):
    for p in src.rglob("*.java"):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        yield p, text


def check(pattern: str, text: str):
    return re.search(pattern, text, re.IGNORECASE)


patterns = {
    "sharedprefs": r'(?:SharedPreferences.*\.edit\(\)|SharedPreferences\.Editor)[\s\S]{0,300}\.putString\(\s*"[^"]*(?:password|passwd|pwd|token|secret|credential|api[-_]?key|session)[^"]*"',
    "senslog": r'(?:Log\.[dvieuw]|System\.out\.print(?:ln)?)\s*\([^)]*(?:password|passwd|pwd|token|secret|credential|session|auth)[^)]*\)',
    "extstorage": r'Environment\.getExternalStorageDirectory\(\)|getExternalFilesDir\s*\(',
    "fileprovider_root": r'<root-path[^>]*\bpath\s*=\s*"/?"[^>]*/>|<external-path[^>]*\bpath\s*=\s*"/?"[^>]*/>',
    "webview_url": r'shouldOverrideUrlLoading[\s\S]{0,300}loadUrl\s*\(\s*url\s*\)',
    "broadcast_sensitive": r'onReceive[\s\S]{0,600}(?:getStringExtra\s*\(\s*"(?:password|passwd|pwd|token|secret|credential|session|newpass|phonenumber)"\)|getSharedPreferences\s*\(\s*"[^"]*"[\s\S]{0,200}getString\s*\(\s*"(?:password|superSecurePassword|EncryptedUsername|token|secret|credential)"\))',
}

for name, pat in patterns.items():
    print(f"\n=== {name} ===")
    for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
        print(f"  ({app})")
        for p, text in java_files(src):
            rel = str(p.relative_to(src))
            # skip framework
            if re.search(r'(?:com/google/android/gms|androidx|android/support|kotlin|kotlinx)/', rel):
                continue
            if name == "fileprovider_root":
                continue
            if check(pat, text):
                m = check(pat, text)
                line = text.count("\n", 0, m.start()) + 1
                print(f"    {rel}:{line}")

# XML fileprovider
print("\n=== fileprovider_root XML ===")
for res, app in [(SHOP_RES, "shop"), (BANK_RES, "bank")]:
    print(f"  ({app})")
    xml_dir = res / "res" / "xml"
    if xml_dir.exists():
        for p in xml_dir.glob("*.xml"):
            text = p.read_text(encoding="utf-8", errors="ignore")
            if check(patterns["fileprovider_root"], text):
                print(f"    {p.name}")
