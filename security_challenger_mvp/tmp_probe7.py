import re
from pathlib import Path

base = Path('data/recovered/data/recovered/sources')
pat = re.compile(r'(?i)(?:String\s+(?![A-Z_]*KEY[A-Z_]*\b)(?i:\w*(?:\bkey\b|\bsecret\b|\biv\b|\bhmac\b|\bsalt\b|\bseed\b)\w*)\s*=\s*"[^"]{16,}"|byte\[\]\s+(?i:\w*(?:\bkey\b|\bsecret\b|\biv\b|\bhmac\b|\bsalt\b|\bseed\b)\w*)\s*=\s*\{[^}]*\}|new\s+SecretKeySpec\s*\()')

for p in base.rglob('*.java'):
    try:
        text = p.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        continue
    for m in pat.finditer(text):
        line = text.count('\n', 0, m.start()) + 1
        print(p.relative_to(base), line, m.group(0)[:80])
