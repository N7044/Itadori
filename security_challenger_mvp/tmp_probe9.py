import re
from pathlib import Path

base = Path('data/recovered/data/recovered/sources')
pat = re.compile(r'(?i)(?:String\s+(?!\w*(?:PATTERN|REGEX|VALIDATOR)\b)\w*(?:password|passwd|pwd|secret|token|api[-_]?key|credential|creds?)\w*\s*=\s*"[^"]{8,}"|\.put\(\s*"[^"]*(?:user|login|auth|creds?|credential|password|secret|token)[^"]*"\s*,\s*"(?=[^"]*\d)(?=[^"]*[^A-Za-z0-9"])[^"]{8,}"\s*\))')

for p in base.rglob('*.java'):
    try:
        text = p.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        continue
    for m in pat.finditer(text):
        line = text.count('\n', 0, m.start()) + 1
        print(p.relative_to(base), line, m.group(0)[:80])
