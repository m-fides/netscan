"""
run.py
======

Entry-point launcher used for building the standalone executable.

PyInstaller freezes the script it is given as the top-level ``__main__``, which
breaks the package-relative imports in ``netscan/__main__.py``
(``from .cli import main``). This launcher uses an *absolute* import instead, so
it packages cleanly.

For normal development you can still run the tool with:  python -m netscan
"""

import sys

from netscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
