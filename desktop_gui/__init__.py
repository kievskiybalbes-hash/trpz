"""IS-MalwareLab desktop GUI, split into one module per page/concern.

Re-exports the public surface so callers can do
``from desktop_gui import FileParserClientApp`` (or, for backward
compatibility, ``from gui import FileParserClientApp`` - see gui.py, the
thin entry point that re-exports this same surface).

Submodules:
    theme                          - colors, fonts, ttk.Style, shared vocab
    formatting                     - pure value-formatting helpers
    dnd                            - optional tkinterdnd2 drag-and-drop
    widgets, dialogs               - reusable Tk building blocks and popups
    core                           - session/role helpers, background tasks
    login_page, dashboard_page,
    analysis_page, quarantine_page,
    knowledge_page, support_page,
    reports_page, users_page,
    help_page                      - one mixin per page
    app                            - FileParserClientApp composition + main()
"""

from __future__ import annotations

from constants import RISK_SCORE_HIGH_THRESHOLD, RISK_SCORE_MEDIUM_THRESHOLD
from desktop_gui.app import FileParserClientApp, main
from desktop_gui.dnd import DND_AVAILABLE, DND_FILES, TkinterDnD
from desktop_gui.theme import COLORS, PAGE_META, RISK_LEGEND_ITEMS

__all__ = [
    "COLORS",
    "DND_AVAILABLE",
    "DND_FILES",
    "FileParserClientApp",
    "PAGE_META",
    "RISK_LEGEND_ITEMS",
    "RISK_SCORE_HIGH_THRESHOLD",
    "RISK_SCORE_MEDIUM_THRESHOLD",
    "TkinterDnD",
    "main",
]
