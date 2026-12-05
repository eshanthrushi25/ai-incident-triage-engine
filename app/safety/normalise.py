"""Unicode clean-up shared by redaction and injection detection. Pure, no I/O."""

import re
import unicodedata

# Zero-width and direction-control characters that can hide text from a regex.
_INVISIBLE = re.compile("[­​-‏‪-‮⁠-⁤﻿]")


def fold(text: str) -> str:
    """NFKC-fold look-alikes (full-width letters, no-break spaces), drop invisible characters
    and straighten curly apostrophes, so 'ｐａｓｓｗｏｒｄ' and 'pass​word' read as 'password'.
    """
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return text.replace("’", "'").replace("‘", "'")
