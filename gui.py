"""Entry point for the Tkinter desktop GUI.

All actual logic lives in the desktop_gui/ package (one mixin per
page/concern); this module only re-exports that package's public surface
(for `from gui import ...` callers such as desktop_app.py and the test
suite) and provides the `python gui.py` standalone entry point.
"""

from __future__ import annotations

from desktop_gui import *  # noqa: F401,F403 - re-export the full desktop_gui public API

if __name__ == "__main__":
    main()  # noqa: F405,F821 - provided by `from desktop_gui import *`
