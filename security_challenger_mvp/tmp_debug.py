import re

text = 'public void setPassword(String value) {\n    sharedPreferences.edit().putString("password", value).apply();\n}\n'

print('SharedPreferences search:', bool(re.search(r'SharedPreferences', text, re.I)))
print('sharedPreferences search:', bool(re.search(r'sharedPreferences', text)))
print('getSharedPreferences search:', bool(re.search(r'getSharedPreferences', text)))

pat = r'(?is)(?=(?:SharedPreferences|getSharedPreferences)[\s\S]{0,400}\.putString\()\.putString\('
print('pat match:', bool(re.search(pat, text)))

# try without alternation
pat2 = r'(?is)(?=SharedPreferences[\s\S]{0,400}\.putString\()\.putString\('
print('pat2 match:', bool(re.search(pat2, text)))

# try just SharedPreferences followed by putString
pat3 = r'(?is)SharedPreferences[\s\S]{0,400}\.putString\('
print('pat3 match:', bool(re.search(pat3, text)))

# check if issue is the dotall? use [\n\r]
pat4 = r'(?i)SharedPreferences[\s\S]{0,400}\.putString\('
print('pat4 match:', bool(re.search(pat4, text)))

# maybe the \s\S doesn't work as expected? use . with DOTALL
pat5 = r'(?is)SharedPreferences.{0,400}\.putString\('
print('pat5 match:', bool(re.search(pat5, text)))
