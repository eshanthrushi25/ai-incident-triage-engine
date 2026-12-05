"""Unicode clean-up shared by redaction and injection detection. Pure, no I/O."""

import re
import unicodedata

# Zero-width and direction-control characters that can hide text from a regex.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def fold(text: str) -> str:
    """NFKC-fold look-alikes (full-width letters, no-break spaces), drop invisible characters
    and straighten curly apostrophes, so 'ｐａｓｓｗｏｒｄ' and 'pass\u200bword' read as 'password'.
    """
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return text.replace("’", "'").replace("‘", "'")
