import re

paths = [
    'data/recovered/sources/com/insecureshop/util/Util.java',
    'data/recovered/sources/com/android/insecurebankv2/CryptoClass.java',
    'data/recovered/sources/com/google/android/gms/iid/InstanceID.java',
    'data/recovered/sources/androidx/core/app/NavUtils.java',
    'data/recovered/sources/android/support/v7/media/MediaControlIntent.java',
    'data/recovered/sources/kotlin/io/FilePathComponents.java',
    'Util.java',
    'com/example/app/Store.java',
]

files_re = re.compile(r'^((?!.*/(?:com/google/android/gms|androidx|android/support|kotlin|kotlinx)/).)*\.java$')
for p in paths:
    print(p, bool(files_re.search(p)))
