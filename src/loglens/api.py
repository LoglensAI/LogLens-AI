"""``loglens.api``: kept for programs that import it. The code is in ``loglens.application.api``.

This file used to be a copy that missed later fixes; for example its ``apply_supervised_head``
used the bundled model on log formats that it was not made for.
"""

from loglens.application.api import *  # noqa: F403
from loglens.application.api import (  # noqa: F401
    AnalysisResult,
    Anomaly,
    analyze,
    analyze_async,
    analyze_entries,
    apply_supervised_head,
)
