import re
from pathlib import Path

base = Path('data/recovered/data/recovered/sources')
patterns = {
    'weak-crypto': re.compile(r'Cipher\.getInstance\("(?:AES"|AES/ECB|DES|TripleDES|3DES|RC2|RC4|Blowfish)|MessageDigest\.getInstance\("(?:MD5|SHA1)'),
    'ssl-proceed': re.compile(r'onReceivedSslError[\s\S]{0,400}handler\.proceed\(\)'),
    'sqlite-concat': re.compile(r'\.(?:rawQuery|execSQL)\s*\([^)]*\+'),
    'weak-root-detection': re.compile(r'(?:new\s+File\s*\(\s*"/system/app/Superuser\.apk"\s*\)|"/system/xbin/which"\s*,\s*"su"|"/system/bin/su")'),
}

for p in base.rglob('*.java'):
    try:
        text = p.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        continue
    for rule, pat in patterns.items():
        for m in pat.finditer(text):
            line = text.count('\n', 0, m.start()) + 1
            print(rule, p.relative_to(base), line, m.group(0)[:80])
