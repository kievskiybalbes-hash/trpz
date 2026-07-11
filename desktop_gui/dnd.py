"""Optional drag-and-drop support (tkinterdnd2), isolated in its own module
so both the app pages and the gui.py entry point can import it without a
circular dependency between the two.
"""

from __future__ import annotations

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD

    DND_AVAILABLE = True
except ImportError:
    DND_AVAILABLE = False
    DND_FILES = None
    TkinterDnD = None
