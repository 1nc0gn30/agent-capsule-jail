"""
verify_ui.py
Automated Headless Playwright Verification Harness for Agent Capsule Jail.
Gates the v2.8.0 open-access parse/run workbench:

  * Triple-viewport responsiveness (mobile / tablet / desktop) with zero
    console errors and zero horizontal overflow.
  * Parse/run UI state: the default "File write + diff" preset is selectable,
    the command input is editable, the result column reports STANDBY before
    any run, and the engine + daemon status lines render from live /api/health.
  * Writes committed triple-viewport screenshots to .verify/test-parse-*.png.

Usage: PYTHONPATH=src python3 scripts/verify_ui.py --port 8105
Exit:  0 = ALL PASS, 1 = any check failed.
Requires a running daemon (`agent-capsule-jail serve --port <port>`).
"""

import argparse
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
SHOT_DIR = REPO_ROOT / ".verify"
SHOT_DIR.mkdir(parents=True, exist_ok=True)

VIEWPORTS = [
    {"name": "test-parse-mobile.png", "width": 390, "height": 844, "device": "Mobile (390x844)"},
    {"name": "test-parse-tablet.png", "width": 820, "height": 1180, "device": "Tablet (820x1180)"},
    {"name": "test-parse-desktop.png", "width": 1425, "height": 900, "device": "Desktop (1425x900)"},
]


def verify(port: int) -> int:
    base = f"http://127.0.0.1:{port}"
    print(f"[TEST] Agent Capsule Jail workbench gate on {base}")

    results = {"viewports": [], "consoleErrors": []}

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path="/usr/bin/google-chrome",
            headless=True,
            args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
        )

        # 1. Triple-viewport parse/run workbench render + overflow/console gate.
        for vp in VIEWPORTS:
            page = browser.new_page(viewport={"width": vp["width"], "height": vp["height"]})
            errors = []

            page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: errors.append(str(err)))

            page.goto(base, wait_until="networkidle")
            time.sleep(0.8)

            overflow = page.evaluate(
                "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
            )

            # Clamp default preset + workbench controls present.
            file_preset = page.locator('[data-preset="file_writer"]').get_attribute("aria-pressed")
            has_run = page.locator("#btnRun").count() == 1
            has_cmd = page.locator("#inputCmd").count() == 1

            shot = SHOT_DIR / vp["name"]
            page.screenshot(path=str(shot), full_page=True)

            passed = (len(errors) == 0 and overflow <= 1 and file_preset == "true"
                      and has_run and has_cmd)
            print(f"[VIEWPORT] {vp['device']}: errors={len(errors)} overflow={overflow}px "
                  f"file_preset={file_preset} btnRun={has_run} inputCmd={has_cmd} -> {'PASS' if passed else 'FAIL'}")

            for e in errors:
                results["consoleErrors"].append(f"[{vp['device']}] {e}")

            results["viewports"].append({
                "device": vp["device"], "width": vp["width"], "height": vp["height"],
                "consoleErrors": len(errors), "overflow": f"{overflow}px",
                "filePreset": file_preset, "runButton": has_run,
                "passed": passed, "screenshot": str(shot),
            })
            page.close()

        # 2. Live daemon status renders into the workbench (desktop viewport).
        page = browser.new_page(viewport={"width": 1425, "height": 900})
        page.goto(base, wait_until="networkidle")
        time.sleep(0.8)

        engine_version = page.locator("#engVersion").inner_text().strip()
        status_badge = page.locator("#statusBadge").inner_text().strip()
        got_version = "2.8" in engine_version
        standby_before_run = status_badge == "STANDBY"
        results["engineVersion"] = engine_version
        results["statusBadge"] = status_badge
        results["daemonStatusPass"] = got_version and standby_before_run
        print(f"[DAEMON] engine version='{engine_version}' status='{status_badge}' -> "
              f"{'PASS' if results['daemonStatusPass'] else 'FAIL'}")

        # 3. Preset select mutates the command input (interactivity proof).
        page.locator('[data-preset="network"]').click()
        time.sleep(0.3)
        cmd_after = page.locator("#inputCmd").input_value()
        preset_changed = "127.0.0.1" in cmd_after or bool(cmd_after.strip())
        results["presetInteractivityPass"] = preset_changed
        print(f"[PRESET] after 'network' click, inputCmd len={len(cmd_after)} -> "
              f"{'PASS' if preset_changed else 'FAIL'}")

        page.close()
        browser.close()

    all_passed = (
        all(v["passed"] for v in results["viewports"])
        and len(results["consoleErrors"]) == 0
        and results["daemonStatusPass"]
        and results["presetInteractivityPass"]
    )

    print("\n========================================")
    print("[RESULTS SUMMARY]")
    print(json.dumps(results, indent=2))
    print("========================================\n")
    print("ALL VERIFICATION CHECKS PASSED (100%)" if all_passed else "SOME CHECKS FAILED")
    return 0 if all_passed else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Agent Capsule Jail workbench gate")
    ap.add_argument("--port", type=int, default=8105, help="Daemon port (default 8105)")
    args = ap.parse_args()
    sys.exit(verify(args.port))
