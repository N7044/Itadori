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


def grep(pattern: str, src: Path, app: str, desc: str):
    pat = re.compile(pattern, re.IGNORECASE)
    print(f"\n=== {desc} ({app}) ===")
    found = False
    for p, text in java_files(src):
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            excerpt = text.splitlines()[line - 1].strip()[:120]
            rel = p.relative_to(src)
            print(f"  {rel}:{line}: {excerpt}")
            found = True
    if not found:
        print("  (none)")


# 1. Plaintext SharedPreferences
print("#1 SharedPreferences putString of password/token/credential keys")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'SharedPreferences.*\.edit\(\)|\.putString\(\s*"[^"]*(?:password|token|credential|secret|session|auth)[^"]*"',
        src,
        app,
        "SharedPreferences edits / sensitive putString",
    )

# 2. Sensitive logging
print("\n#2 Sensitive logging")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'\b(?:Log\.[dvieuw]|System\.out\.print)\s*\([^)]*(?:password|token|credential|secret|session|auth)',
        src,
        app,
        "Log/System.out with sensitive terms",
    )

# 3. External storage writes
print("\n#3 External/SD-card storage writes")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'Environment\.getExternalStorageDirectory\(\)|getExternalFilesDir\s*\(',
        src,
        app,
        "External storage usage",
    )

# 4. FileProvider XML
print("\n#4 FileProvider paths XML")
for res, app in [(SHOP_RES, "shop"), (BANK_RES, "bank")]:
    print(f"\n  ({app})")
    xml_dir = res / "res" / "xml"
    if xml_dir.exists():
        for p in xml_dir.glob("*.xml"):
            text = p.read_text(encoding="utf-8", errors="ignore")
            if "external-path" in text or "files-path" in text or "cache-path" in text or "root-path" in text:
                print(f"  {p.name}:\n{text[:800]}")
    else:
        print("  no res/xml directory")

# 5. Implicit intents with sensitive extras
print("\n#5 Implicit intents with sensitive extras")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'new\s+Intent\s*\(\s*\)[\s\S]{0,200}(?:password|token|credential|secret|session|auth)[\s\S]{0,200}(?:startActivity|sendBroadcast)',
        src,
        app,
        "Implicit Intent + sensitive extras",
    )

# 6. Chooser / FileProvider grant
print("\n#6 Chooser / FileProvider URI grant")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'getUriForFile|FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION|createChooser',
        src,
        app,
        "FileProvider URI grants / Chooser",
    )

# 7. Glide version string
print("\n#7 Glide version")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(r'glide|Glide', src, app, "Glide references")

# 8. AWS Cognito / identity pool
print("\n#8 AWS Cognito / identity pool / access keys")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'CognitoCachingCredentialsProvider|IdentityPoolId|CognitoIdentity|Cognito\w+|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}',
        src,
        app,
        "AWS/Cognito references",
    )

# 9. WebView URL validation
print("\n#9 WebView URL validation bypass")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'shouldOverrideUrlLoading|WebViewClient',
        src,
        app,
        "WebViewClient / shouldOverrideUrlLoading",
    )

# 10. Exported BroadcastReceiver onReceive
print("\n#10 Exported BroadcastReceiver onReceive")
for src, app in [(SHOP_SRC, "shop"), (BANK_SRC, "bank")]:
    grep(
        r'extends\s+BroadcastReceiver|onReceive\s*\(',
        src,
        app,
        "BroadcastReceiver / onReceive",
    )
