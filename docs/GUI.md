# GUI

Tkinter (`tkinter` + `ttk`), optional drag-and-drop via `tkinterdnd2`
(`desktop_gui/dnd.py` - the app works without it, drag-and-drop just falls
back to click-to-browse).

## Structure

See [Architecture.md](Architecture.md#desktop_gui-module-map) for the full
module map. In short: `desktop_gui/app.py` composes one `*PageMixin` per
page (analysis, quarantine, knowledge, support, reports/stats, users, help)
plus shared `core`/`theme`/`widgets`/`dialogs` mixins into
`FileParserClientApp`.

## Theming

All colors/fonts are centralized in `desktop_gui/theme.py`'s `COLORS` dict
and `FONT_FAMILY` - never hardcode a hex color or font name in a page
module. `ttk.Style` is configured once in `ThemeMixin.configure_style()`
(called from `FileParserClientApp.__init__`).

## Risk score display

`constants.py` (`RISK_SCORE_MEDIUM_THRESHOLD`, `RISK_SCORE_HIGH_THRESHOLD`)
is the single source of truth for risk classification, shared by
`file_parser.py` (computes the score), `desktop_gui.analysis_page.draw_risk`
(colors the gauge) and `desktop_gui.theme.RISK_LEGEND_ITEMS` (the legend
text under the gauge) and `desktop_gui.core.AppCoreMixin.risk_tags` (tree
row coloring). If you ever need a different threshold, change it once in
`constants.py` - every display derives from it, so the gauge color and the
legend text can never disagree again (they used to, before the 2026-07 fix
- see `tests/test_regression.py::RiskThresholdConsistencyTests`).

## Background work / not freezing the UI

Every network call goes through `desktop_gui.core.AppCoreMixin.run_thread`:
runs `task()` on a daemon thread, marshals the result back to the main
thread via `root.after(0, ...)` before calling the success/error callback.
Never call `self.client.*` directly from a button command - wrap it in
`run_thread`, following the pattern in any existing page (e.g.
`login_page.py:login`).

`knowledge_page.py`'s `refresh_knowledge()` fans its 8 independent GET
requests out via `concurrent.futures.ThreadPoolExecutor` instead of calling
them one after another - wall-clock time is roughly the slowest single
request instead of the sum of all 8.

## DPI awareness

`desktop_app.py` calls `enable_windows_dpi_awareness()` (via
`ctypes.windll.shcore.SetProcessDpiAwareness`, falling back to
`SetProcessDPIAware`) before creating the Tk root, so the app is not
upscaled/blurred by Windows on displays above 100% scaling.

## Manual smoke test

There is no automated GUI test framework in this project (Tkinter has no
first-class headless test story). The closest thing is a manual smoke
script pattern: instantiate `FileParserClientApp` with a real `tk.Tk()`
root, set `app.user` to a fake admin dict, and call `app.show_main()` +
`app.show_page(...)` for every page + `app.render_*()` with fake data -
this forces every tab/dialog to actually build without needing a live
server or real button clicks. Used during the 2026-07 `desktop_gui/` split
to verify no page was broken by the refactor; not checked into `tests/`
since it opens a real window (not appropriate for headless CI).
