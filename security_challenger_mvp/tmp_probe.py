import re
from pathlib import Path

files = {
    'Util.java': Path('data/recovered/data/recovered/sources/com/insecureshop/util/Util.java').read_text(),
    'CryptoClass.java': Path('data/recovered/data/recovered/sources/com/android/insecurebankv2/CryptoClass.java').read_text(),
    'CustomWebViewClient.java': Path('data/recovered/data/recovered/sources/com/insecureshop/util/CustomWebViewClient.java').read_text(),
    'PostLogin.java': Path('data/recovered/data/recovered/sources/com/android/insecurebankv2/PostLogin.java').read_text(),
    'ViewStatement.java': Path('data/recovered/data/recovered/sources/com/android/insecurebankv2/ViewStatement.java').read_text(),
    'TrackUserContentProvider.java': Path('data/recovered/data/recovered/sources/com/android/insecurebankv2/TrackUserContentProvider.java').read_text(),
}

patterns = {
    'hardcoded-password': r'(?i)(?:String\s+\w*(?:password|passwd|pwd|secret|token|api[-_]?key|credential|creds?)\w*\s*=\s*"[^"]{8,}"|\.put\(\s*"[^"]*(?:user|login|auth|creds?|credential|password|secret|token)[^"]*"\s*,\s*"(?=[^"]*\d)(?=[^"]*[^A-Za-z0-9"])[^"]{8,}"\s*\))',
    'hardcoded-crypto-key': r'(?i)(?:String\s+\w*(?:key|secret|iv|hmac|salt|seed)\w*\s*=\s*"[^"]{16,}"|byte\[\]\s+\w*(?:iv|key|salt|hmac|seed)\w*\s*=\s*\{[^}]*\}|new\s+SecretKeySpec\s*\()',
    'weak-crypto': r'Cipher\.getInstance\("(?:AES/ECB|DES|TripleDES|3DES|RC2|RC4|Blowfish)|MessageDigest\.getInstance\("(?:MD5|SHA1)',
    'ssl-proceed': r'onReceivedSslError[\s\S]{0,400}handler\.proceed\(\)',
    'sqlite-concat': r'\.(?:rawQuery|execSQL)\s*\([^)]*\+',
    'weak-root-detection': r'(?:new\s+File\s*\(\s*"/system/app/Superuser\.apk"\s*\)|"/system/xbin/which"\s*,\s*"su"|"/system/bin/su")',
}

for name, text in files.items():
    print(f"=== {name} ===")
    for rule, pat in patterns.items():
        m = re.search(pat, text)
        if m:
            print(f"  {rule}: MATCH at line {text.count(chr(10), 0, m.start())+1}: {m.group(0)[:80]}")
    print()
