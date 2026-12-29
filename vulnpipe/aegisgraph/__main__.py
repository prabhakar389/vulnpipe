"""Allow `python -m vulnpipe.aegisgraph ...`."""

import sys

from .cli import main

raise SystemExit(main())
