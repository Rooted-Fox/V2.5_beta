"""Multi-tool black-box scan pipeline — live progress, live findings, and
real pause/resume/stop control over the running scan.

Scan stages and their progress weights (must sum to 100):
  ZAP spider        10%
  ZAP active scan   35%
  SQLMap            10%
  Nuclei            10%
  Nikto              8%
  SSL scanner        5%
  FFuf               7%
  Exposed paths      3%
  NVD historic      12%

Findings are pushed to the pending queue as soon as each individual
scanner finishes (and, for ZAP specifically, periodically *during* the
active scan) rather than being buffered until the entire target is done -
this is what makes the Enumerated Findings tab update live during a scan
instead of going blank until everything finishes.
"""
from __future__ import annotations

import concurrent.futures
import functools
import threading
from typing import Callable, List, Optional
from urllib.parse import urlparse

from models import RawFinding
from pending_store import PendingFindingsStore
from runtime_settings import get_settings
from scan_control import ScanControl
from scanners.base import ScannerNotInstalled
from scanners.exposed_paths import check_exposed_paths
from scanners.ffuf_scanner import run_ffuf
from scanners.nikto_scanner import run_nikto
from scanners.nuclei_scanner import run_nuclei
from scanners.nvd_scanner import run_nvd_scan
from scanners.sqlmap_scanner import run_sqlmap
from scanners.ssl_scanner import run_ssl_scan
from scanners.zap_scanner import ZapScanner

_WEIGHTS = {
    "zap_spider": 10, "zap_active": 35, "sqlmap": 10, "nuclei": 10,
    "nikto": 8, "ssl": 5, "ffuf": 7, "exposed": 3, "nvd": 12,
}


def _default_app_name(url: str) -> str:
    return urlparse(url).hostname or url


class Orchestrator:
    def __init__(self, target_urls: List[str], app_names: Optional[List[str]] = None,
                 scan_mode: str = "thorough"):
        self.target_urls = target_urls if isinstance(target_urls, list) else [target_urls]
        self.app_names = app_names or []
        self.scan_mode = scan_mode if scan_mode in ("fast", "thorough") else "thorough"
        self.pending_store = PendingFindingsStore()
        self.scanner_log: List[str] = []
        self.control = ScanControl()
        self._progress = 0
        self._progress_lock = threading.Lock()
        self._status_message = "Initialising..."
        self._current_app_name = ""

    # ---- pause/resume/stop, called from scan_runner ----

    def pause(self) -> None:
        self.control.request_pause()
        with self._progress_lock:
            self._status_message = "Paused"

    def resume(self) -> None:
        self.control.request_resume()
        with self._progress_lock:
            self._status_message = "Resuming..."

    def stop(self) -> None:
        self.control.request_stop()
        with self._progress_lock:
            self._status_message = "Stopping..."

    @property
    def is_paused(self) -> bool:
        return self.control.pause_requested.is_set()

    # ---- progress ----

    @property
    def progress(self) -> int:
        with self._progress_lock:
            return self._progress

    @property
    def status_message(self) -> str:
        with self._progress_lock:
            return self._status_message

    def _advance(self, stage: str, message: str) -> None:
        weight = _WEIGHTS.get(stage, 0)
        with self._progress_lock:
            if message not in ("Paused", "Resuming..."):
                self._progress = min(100, self._progress + weight)
            self._status_message = message

    # ---- live findings ----

    def _push_live(self, findings: List[RawFinding], fallback_url: str = "") -> None:
        """Tags and immediately saves findings to the pending queue, so
        they show up on the Enumerated Findings tab right away instead of
        waiting for the whole scan to finish."""
        if not findings:
            return
        if get_settings()["skip_info_findings"]:
            findings = [f for f in findings if (f.raw_severity or "").lower() != "info"]
        for f in findings:
            f.app_name = self._current_app_name
            if not f.url and fallback_url:
                f.url = fallback_url
        if findings:
            self.pending_store.save_many(findings)

    def _safe_run(self, fn: Callable, *args, stage: str, label: str) -> List[RawFinding]:
        if self.control.should_stop():
            self.scanner_log.append(f"[skipped] {label}: scan was stopped before this stage started")
            return []
        try:
            return fn(*args)
        except ScannerNotInstalled as exc:
            self.scanner_log.append(f"[skip] {label}: {exc}")
            return []
        except Exception as exc:
            self.scanner_log.append(f"[error] {label}: {exc}")
            return []

    def _scan_one(self, target_url: str, app_name: str) -> List[RawFinding]:
        self._current_app_name = app_name
        all_findings: List[RawFinding] = []

        # Phase 1: ZAP — runs solo, streams findings live during its own scan
        self._advance("zap_spider", "Crawling application structure...")
        zap = ZapScanner(target_url, scan_mode=self.scan_mode)
        try:
            zap_findings = zap.scan(
                progress_callback=self._zap_progress_cb,
                control=self.control,
                findings_callback=lambda fs: self._push_live(fs, fallback_url=target_url),
            )
            all_findings.extend(zap_findings)
        except ScannerNotInstalled as exc:
            self.scanner_log.append(f"[skip] zap: {exc}")
        except Exception as exc:
            self.scanner_log.append(f"[error] zap: {exc}")

        if self.control.should_stop():
            with self._progress_lock:
                self._status_message = "Stopped"
            return all_findings

        # Phase 2: parallel scanners — each pushes its own findings live
        # the moment IT finishes, not when every scanner in the batch is done
        sqlmap_with_mode = functools.partial(run_sqlmap, scan_mode=self.scan_mode, control=self.control)
        nikto_with_control = functools.partial(run_nikto, control=self.control)
        ffuf_with_control = functools.partial(run_ffuf, control=self.control)
        parallel = [
            ("sqlmap",  sqlmap_with_mode,      target_url, "sqlmap",  "Testing SQL injection paths..."),
            ("nuclei",  run_nuclei,            target_url, "nuclei",  "Running CVE template checks..."),
            ("nikto",   nikto_with_control,    target_url, "nikto",   "Analysing server configuration..."),
            ("ssl",     run_ssl_scan,          target_url, "ssl",     "Checking TLS/cryptographic posture..."),
            ("ffuf",    ffuf_with_control,     target_url, "ffuf",    "Discovering hidden endpoints..."),
            ("exposed", check_exposed_paths,   target_url, "exposed", "Checking for exposed sensitive files..."),
            ("nvd",     run_nvd_scan,          target_url, "nvd",     "Looking up historic CVEs..."),
        ]

        def run_parallel(item):
            stage, fn, url, label, msg = item
            if self.control.pause_requested.is_set():
                self.control.wait_while_paused()
            results = self._safe_run(fn, url, stage=stage, label=label)
            self._push_live(results, fallback_url=url)   # <-- pushed as soon as THIS scanner finishes
            self._advance(stage, msg)
            return results

        with concurrent.futures.ThreadPoolExecutor(max_workers=7) as executor:
            futures = {executor.submit(run_parallel, item): item for item in parallel}
            for batch in concurrent.futures.as_completed(futures):
                try:
                    all_findings.extend(batch.result())
                except Exception:
                    pass

        return all_findings

    def _zap_progress_cb(self, stage: str) -> None:
        if stage == "spider_done":
            self._advance("zap_spider", "Application crawl complete, active scanning...")
        elif stage == "active_done":
            self._advance("zap_active", "Active vulnerability scan complete...")
        elif stage == "paused":
            with self._progress_lock:
                self._status_message = "Paused"
        elif stage == "resumed":
            with self._progress_lock:
                self._status_message = "Resuming active scan..."

    def scan(self) -> List[RawFinding]:
        all_findings: List[RawFinding] = []
        for i, url in enumerate(self.target_urls):
            if self.control.should_stop():
                self.scanner_log.append(f"[stopped] Scan stopped before reaching {url}")
                break
            app_name = (self.app_names[i] if i < len(self.app_names) else None) or _default_app_name(url)
            with self._progress_lock:
                self._progress = 0
                self._status_message = f"Starting scan of {app_name}..."
            findings = self._scan_one(url, app_name)
            all_findings.extend(findings)
            # no extra save here — every scanner already pushed its own
            # findings live via _push_live() as soon as it finished

        with self._progress_lock:
            self._progress = 100
            self._status_message = "Stopped" if self.control.should_stop() else "Scan complete"
        return all_findings
