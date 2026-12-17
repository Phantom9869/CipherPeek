"""Open one site in the same browser setup the collector trained with.

The model was trained on visits made by `collector.capture.browse`: Playwright's
Chromium (system Chrome first, if Playwright can start it), headless, with
`--no-sandbox --disable-dev-shm-usage`, a fresh context (empty cache and
cookies) for every visit, `wait_until="load"`, then 1.5 s more.

This launcher repeats that setup, so a visit from a second laptop looks like
the training visits. The differences are deliberate and printed at startup:

- It is headed by default so the person at the laptop can see the page.
  Pass `--headless` to match training exactly.
- The proxy can be on another machine (`--proxy-host`), for the two-laptop demo.

A normal everyday browser (different version, cache, extensions, sync, Safe
Browsing, search suggestions) produces traffic the model was not trained on.
Accuracy on such a browser is UNMEASURED.

    python -m collector.controlled_browser en.wikipedia.org
    python -m collector.controlled_browser en.wikipedia.org --proxy-host 192.168.137.1
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from collector.capture import site_url

# Same flags as collector.capture.browse.
TRAINING_ARGS = ["--no-sandbox", "--disable-dev-shm-usage"]
SETTLE_MS = 1500


async def launch_once(url: str, proxy: str, headless: bool, hold: bool) -> str:
    """Load ``url`` once in a fresh context. Returns which browser binary ran."""

    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        launch_args = {"headless": headless, "proxy": {"server": proxy}, "args": list(TRAINING_ARGS)}
        try:
            browser = await playwright.chromium.launch(channel="chrome", **launch_args)
            which = "system Chrome (Playwright channel=chrome), as the collector tries first"
        except Exception:
            browser = await playwright.chromium.launch(**launch_args)
            which = "Playwright-managed Chromium"
        # A new context is a fresh, throwaway profile: empty cache, empty cookies.
        context = await browser.new_context()
        page = await context.new_page()
        try:
            print(f"browser: {which}")
            await page.goto(url, wait_until="load", timeout=45000)
            await page.wait_for_timeout(SETTLE_MS)
            if hold and not headless:
                print("Page loaded. Close the browser window to end this visit.")
                closed = asyncio.Event()
                page.on("close", lambda _page: closed.set())
                browser.on("disconnected", lambda _browser: closed.set())
                await closed.wait()
        finally:
            try:
                await context.clear_cookies()
                await context.close()
                await browser.close()
            except Exception:
                pass
    return which


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Visit one site with the collector's controlled browser")
    parser.add_argument("site", help="host or URL, e.g. en.wikipedia.org")
    parser.add_argument("--proxy-host", default="127.0.0.1", help="machine running the CipherPeek proxy (default 127.0.0.1)")
    parser.add_argument("--proxy-port", type=int, default=9050)
    parser.add_argument("--headless", action="store_true", help="match the headless training browser exactly")
    parser.add_argument("--no-hold", action="store_true", help="close right after load + 1.5 s, like the collector")
    args = parser.parse_args(argv)
    try:
        _host, url = site_url(args.site.strip())
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    proxy = f"http://{args.proxy_host}:{args.proxy_port}"
    print(f"opening {url} through {proxy}")
    if not args.headless:
        print("note: headed window. Training used headless Chromium; pass --headless to match it exactly.")
    if args.proxy_host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "note: the hop from this laptop to the proxy is NOT inside the tunnel, "
            "so anyone on that link can see site names. Use a hotspot or cable with only the two laptops."
        )
    try:
        asyncio.run(launch_once(url, proxy, args.headless, not args.no_hold))
    except Exception as exc:
        print(f"controlled browser failed: {exc}", file=sys.stderr)
        print("If Playwright's Chromium is missing: python -m playwright install chromium", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
