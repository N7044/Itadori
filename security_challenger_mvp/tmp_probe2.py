import re
from pathlib import Path

text = Path('data/recovered/data/recovered/sources/com/android/insecurebankv2/CryptoClass.java').read_text()

patterns = [
    r'(?i)(?:String\s+\w*(?:key|secret|iv|hmac|salt|seed)\w*\s*=\s*"[^"]{16,}"|byte\[\]\s+\w*(?:iv|key|salt|hmac|seed)\w*\s*=\s*\{[^}]*\}|new\s+SecretKeySpec\s*\()',
    r'(?i)byte\[\]\s+\w*iv\w*\s*=\s*\{[^}]*\}',
    r'(?i)byte\[\]\s+\w*iv\w*',
]

for pat in patterns:
    print('PAT:', pat[:60])
    print('findall:', re.findall(pat, text)[:3])
    print()
