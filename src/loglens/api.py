"""``loglens.api``: kept for programs that import it. The code is in ``loglens.application.api``."""

from loglens.application.api import *  # noqa: F403
from loglens.application.api import (  # noqa: F401
    AnalysisResult,
    Anomaly,
    analyze,
    analyze_async,
    analyze_entries,
    apply_model,
)
