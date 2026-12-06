import argparse
import json
import os
import sys
from pathlib import Path
from typing import List
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.collector import MalwareBazaarCollector
from src.config import settings
from src.enricher import VirusTotalEnricher
from src.reporter import TelemetryReporter
from src.scanner import YaraScanner

console = Console()


def cmd_lint(args: argparse.Namespace) -> int:
    """Validate all YARA rules for syntax errors."""
    console.print(Panel("[bold blue]Validating YARA Rules[/bold blue]"))
    scanner = YaraScanner(
        rules_root=settings.rules_dir,
        active_platforms=settings.active_platforms,
    )

    total_files = sum(len(files) for files in scanner.rule_files.values())
    console.print(f"[*] Found [cyan]{total_files}[/cyan] rule file(s) across platforms: {', '.join(scanner.active_platforms)}")

    valid, errors = scanner.validate_rules()
    if valid:
        console.print("[bold green]All YARA rules compiled and validated successfully![/bold green]")
        return 0
    else:
        console.print("[bold red]Syntax errors found in YARA rules:[/bold red]")
        for err in errors:
            console.print(f"  * [red]{err}[/red]")
        return 1


def cmd_scan_local(args: argparse.Namespace) -> int:
    """Scan a local file or directory."""
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        console.print(f"[bold red]Target path not found: {target}[/bold red]")
        return 1

    target_platform = getattr(args, "platform", "all") or "all"
    active_platforms = [target_platform] if target_platform != "all" else settings.active_platforms

    scanner = YaraScanner(
        rules_root=settings.rules_dir,
        active_platforms=active_platforms,
    )
    valid, errors = scanner.validate_rules()
    if not valid:
        console.print("[bold red]YARA syntax errors found in rules:[/bold red]")
        for err in errors:
            console.print(f"  * {err}")
        return 1

    scanner.compile()
    console.print(f"[bold blue]Scanning {target} using platform rules: [bold cyan]{', '.join(active_platforms)}[/bold cyan]...[/bold blue]")

    files_to_scan = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
    all_hits = []

    vt_enricher = None
    if getattr(args, "record", False) and settings.virustotal_config.get("enabled", True) and settings.virustotal_api_key:
        vt_enricher = VirusTotalEnricher(
            api_key=settings.virustotal_api_key,
            rate_limit_seconds=settings.virustotal_config.get("rate_limit_seconds", 15.0),
        )

    for f in files_to_scan:
        hits = scanner.scan_file(f)
        if hits:
            for h in hits:
                h["source_feed"] = "Local File"
                console.print(f"\n  [bold red]MATCH DETECTED![/bold red] Rule: [bold yellow]{h['rule_name']}[/bold yellow] in [cyan]{f.name}[/cyan]")
                meta = h.get("meta", {})
                if meta.get("description"):
                    console.print(f"    Description: [dim]{meta['description']}[/dim]")
                if meta.get("threat_type"):
                    console.print(f"    Threat Type: [dim]{meta['threat_type']}[/dim]")

                matched_strs = h.get("matched_strings", [])
                if matched_strs:
                    console.print("    [bold]Matched Signatures & Offsets:[/bold]")
                    for s in matched_strs:
                        console.print(f"      - [{s['offset']}] [bold yellow]{s['identifier']}[/bold yellow]: {s['data_preview']}")

                if getattr(args, "record", False):
                    if vt_enricher:
                        sha = h.get("sample_sha256")
                        console.print(f"    [cyan]Querying VirusTotal for hash {sha[:12]}...[/cyan]")
                        vt_data = vt_enricher.lookup_hash(sha)
                        h["vt_enrichment"] = vt_data
                        if vt_data.get("vt_status") == "success":
                            console.print(f"    [green]VT Detections: {vt_data.get('detection_ratio')} | Label: {vt_data.get('suggested_threat_label')}[/green]")
                    all_hits.append(h)

            if not getattr(args, "record", False):
                all_hits.extend(hits)

    console.print(f"\n[bold green]Scan complete. {len(files_to_scan)} file(s) scanned, {len(all_hits)} hit(s) found.[/bold green]")

    if getattr(args, "record", False) and all_hits:
        reporter = TelemetryReporter(
            hits_file=settings.hits_file,
            stats_file=settings.stats_file,
            report_file=settings.report_file,
        )
        reporter.record_run(len(files_to_scan), all_hits, settings.active_platforms)
        console.print("[bold green]Recorded hits to telemetry database and updated dashboard data![/bold green]")
        console.print("Run [cyan]git add yara-rules/ telemetry/ dashboard/ assets/ && git commit -m 'feat: add rule and local sample telemetry' && git push[/cyan] to deploy to GitHub Pages.")

    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    """Execute live hunting against MalwareBazaar + VirusTotal enrichment + telemetry logging."""
    console.print(Panel("[bold magenta]Starting Yarafy Feed Hunting Workflow[/bold magenta]"))

    # 1. Initialize Scanner
    scanner = YaraScanner(
        rules_root=settings.rules_dir,
        active_platforms=settings.active_platforms,
    )
    valid, errors = scanner.validate_rules()
    if not valid:
        console.print("[bold red]Cannot proceed with hunt: YARA syntax errors detected.[/bold red]")
        for err in errors:
            console.print(f"  * {err}")
        return 1

    scanner.compile()
    console.print(f"[*] Compiled rules for active platforms: [bold cyan]{', '.join(settings.active_platforms)}[/bold cyan]")

    # 2. Initialize Collector & Reporter
    collector = MalwareBazaarCollector(api_key=settings.malwarebazaar_api_key)
    vt_enricher = VirusTotalEnricher(
        api_key=settings.virustotal_api_key,
        rate_limit_seconds=settings.virustotal_config.get("rate_limit_seconds", 15.0),
    )
    reporter = TelemetryReporter(
        hits_file=settings.hits_file,
        stats_file=settings.stats_file,
        report_file=settings.report_file,
        webhook_url=settings.webhook_url,
    )

    # 3. Collect Samples for Active Platforms
    mb_cfg = settings.malwarebazaar_config
    total_samples_meta = []

    target_platform = getattr(args, "platform", "all") or "all"
    query_platforms = [target_platform] if target_platform != "all" else settings.active_platforms

    custom_tags = [t.strip() for t in args.tags.split(",") if t.strip()] if getattr(args, "tags", None) else None
    custom_file_types = [ft.strip() for ft in args.file_type.split(",") if ft.strip()] if getattr(args, "file_type", None) and args.file_type.strip() else None
    custom_signatures = [s.strip() for s in args.signature.split(",") if s.strip()] if getattr(args, "signature", None) else None
    limit = args.limit or mb_cfg.get("limit", 25)

    for platform in query_platforms:
        file_types = custom_file_types if custom_file_types else mb_cfg.get("platform_file_types", {}).get(platform, [])
        tags = custom_tags if custom_tags else mb_cfg.get("platform_tags", {}).get(platform, [])
        console.print(f"[*] Target Platform: [bold green]{platform.upper()}[/bold green]")
        if file_types:
            console.print(f"    File Types: [yellow]{file_types}[/yellow]")
        if tags:
            console.print(f"    Tags: [yellow]{tags}[/yellow]")
        if custom_signatures:
            console.print(f"    Signatures: [yellow]{custom_signatures}[/yellow]")

        samples = collector.query_platform_samples(
            platform=platform,
            file_types=file_types,
            tags=tags,
            signatures=custom_signatures,
            limit_per_query=limit,
        )
        total_samples_meta.extend(samples)

    # Deduplicate
    unique_samples = {s["sha256_hash"]: s for s in total_samples_meta if "sha256_hash" in s}
    sample_list = list(unique_samples.values())
    console.print(f"[bold green]Retrieved {len(sample_list)} unique candidate samples to scan.[/bold green]")

    if not sample_list:
        console.print("[yellow]No new samples returned from feed queries.[/yellow]")
        reporter.record_run(0, [], settings.active_platforms)
        return 0

    # 4. Download and Scan Samples
    matched_hits = []
    scanned_count = 0

    for i, s_meta in enumerate(sample_list, 1):
        sha256 = s_meta["sha256_hash"]
        fname = s_meta.get("file_name") or "sample.bin"
        console.print(f"[{i}/{len(sample_list)}] Downloading & scanning {sha256[:12]}... ({fname})")

        dl_res = collector.download_sample_bytes(sha256)
        if not dl_res:
            continue

        sample_name, sample_bytes = dl_res
        scanned_count += 1

        hits = scanner.scan_data(sample_bytes, sample_name=sample_name)
        if hits:
            for hit in hits:
                console.print(f"  [bold red]MATCH DETECTED![/bold red] Rule: [bold yellow]{hit['rule_name']}[/bold yellow]")
                hit["source_feed"] = "MalwareBazaar"
                hit["platform"] = s_meta.get("_source_platform") or hit.get("namespace", "").split("_")[0]
                # Attach MalwareBazaar metadata
                hit["mb_metadata"] = {
                    "first_seen": s_meta.get("first_seen"),
                    "file_type": s_meta.get("file_type"),
                    "signature": s_meta.get("signature"),
                    "tags": s_meta.get("tags", []),
                }

                # 5. Enrich with VirusTotal
                if settings.virustotal_config.get("enabled", True):
                    console.print(f"  [cyan]Querying VirusTotal for hash {sha256[:12]}...[/cyan]")
                    vt_data = vt_enricher.lookup_hash(sha256)
                    hit["vt_enrichment"] = vt_data
                    if vt_data.get("vt_status") == "success":
                        console.print(f"  [green]VT Detections: {vt_data.get('detection_ratio')} | Label: {vt_data.get('suggested_threat_label')}[/green]")

                matched_hits.append(hit)

    # 6. Record Telemetry
    stats = reporter.record_run(scanned_count, matched_hits, settings.active_platforms)
    new_count = stats.get("new_hits_this_run", 0)
    refreshed_count = stats.get("refreshed_hits_this_run", 0)
    console.print(Panel(
        f"[bold green]Hunt Complete![/bold green]\n"
        f"* Samples Downloaded & Scanned: [cyan]{scanned_count}[/cyan]\n"
        f"* Positive Hits in this run: [bold red]{len(matched_hits)}[/bold red] ([bold green]{new_count}[/bold green] new unique, [bold yellow]{refreshed_count}[/bold yellow] refreshed)\n"
        f"* Total Lifetime Unique Hits: [bold yellow]{stats['total_hits']}[/bold yellow]\n"
        f"* Report saved to: [magenta]{settings.report_file}[/magenta]"
    ))

    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Launch interactive telemetry visualization dashboard in browser."""
    import http.server
    import socketserver
    import webbrowser
    from src.config import PROJECT_ROOT

    reporter = TelemetryReporter(
        hits_file=settings.hits_file,
        stats_file=settings.stats_file,
        report_file=settings.report_file,
    )
    stats = reporter.load_stats()
    hits = reporter.load_hits()
    reporter.generate_dashboard_data(stats, hits)

    port = getattr(args, "port", 8080) or 8080
    dashboard_url = f"http://localhost:{port}/dashboard/"

    console.print(Panel(
        f"[bold blue]Yarafy Telemetry Dashboard[/bold blue]\n\n"
        f"Serving dashboard at: [bold cyan]{dashboard_url}[/bold cyan]\n"
        f"Press [bold red]Ctrl+C[/bold red] to stop server."
    ))

    os.chdir(PROJECT_ROOT)

    class DashboardHandler(http.server.SimpleHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode("utf-8"))

        def do_POST(self):
            content_len = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_len)
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                data = {}

            if self.path == "/api/refresh-sample-vt":
                sha256 = (data.get("sha256") or "").strip()
                if not sha256:
                    return self._send_json(400, {"error": "Missing sha256 parameter"})
                if not settings.virustotal_api_key:
                    return self._send_json(400, {
                        "error": "VT_API_KEY is not configured in .env. Please set VT_API_KEY in .env to enable live reanalysis."
                    })

                console.print(f"[cyan]Dashboard: Reanalyzing VirusTotal score for {sha256[:12]}...[/cyan]")
                enricher = VirusTotalEnricher(
                    api_key=settings.virustotal_api_key,
                    rate_limit_seconds=settings.virustotal_config.get("rate_limit_seconds", 15.0),
                )
                vt_data = enricher.lookup_hash(sha256)

                if vt_data.get("vt_status") == "success":
                    current_hits = reporter.load_hits()
                    updated = False
                    for h in current_hits:
                        if h.get("sample_sha256") == sha256:
                            h["vt_enrichment"] = vt_data
                            updated = True

                    if updated:
                        with open(settings.hits_file, "w", encoding="utf-8") as f:
                            json.dump(current_hits, f, indent=2)
                        current_stats = reporter.load_stats()
                        reporter.generate_dashboard_data(current_stats, current_hits)
                        reporter.generate_dashboard_preview(current_stats, current_hits)
                        reporter.generate_markdown_report(current_stats, current_hits, [])

                    console.print(f"[bold green]Updated score: {vt_data.get('detection_ratio')} | Label: {vt_data.get('suggested_threat_label')}[/bold green]")
                    return self._send_json(200, {
                        "status": "success",
                        "detection_ratio": vt_data.get("detection_ratio"),
                        "suggested_threat_label": vt_data.get("suggested_threat_label"),
                        "vt_enrichment": vt_data,
                    })

                console.print(f"[bold red]VT lookup returned: {vt_data.get('vt_status')} - {vt_data.get('reason')}[/bold red]")
                return self._send_json(200, {
                    "status": vt_data.get("vt_status"),
                    "error": vt_data.get("reason", "VirusTotal lookup failed"),
                    "vt_enrichment": vt_data,
                })

            if self.path == "/api/manage-rule":
                try:
                    result = reporter.manage_rule(
                        action=(data.get("action") or "").strip(),
                        file_path=(data.get("file_path") or "").strip(),
                        rule_name=(data.get("rule_name") or "").strip(),
                        rule_code=data.get("rule_code") or "",
                        purge_hits=bool(data.get("purge_hits", False)),
                        active_platforms=settings.active_platforms,
                    )
                    return self._send_json(200, result)
                except Exception as e:
                    return self._send_json(400, {"status": "error", "error": str(e)})

            super().do_POST()

        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

    handler = DashboardHandler

    class SilentServer(socketserver.TCPServer):
        allow_reuse_address = True

    try:
        with SilentServer(("", port), handler) as httpd:
            webbrowser.open(dashboard_url)
            httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Dashboard server stopped.[/bold yellow]")
        return 0
    except Exception as e:
        console.print(f"[bold red]Error starting dashboard server: {e}[/bold red]")
        return 1


def cmd_refresh_vt(args: argparse.Namespace) -> int:
    """Refresh historical VirusTotal detection scores for recorded hits."""
    console.print(Panel("[bold cyan]Refreshing VirusTotal Telemetry Scores[/bold cyan]"))

    if not settings.virustotal_api_key:
        console.print("[bold red]VT_API_KEY is not set. Please configure your VirusTotal API key in .env or GitHub Secrets.[/bold red]")
        return 1

    reporter = TelemetryReporter(
        hits_file=settings.hits_file,
        stats_file=settings.stats_file,
        report_file=settings.report_file,
        webhook_url=settings.webhook_url,
    )
    hits = reporter.load_hits()
    if not hits:
        console.print("[yellow]No hits found in telemetry/hits.json.[/yellow]")
        return 0

    mode = getattr(args, "mode", "zero-only") or "zero-only"
    limit = getattr(args, "limit", 20) or 20
    target_sha = (getattr(args, "sha256", None) or "").strip().lower()

    candidates = []
    if target_sha:
        candidates = [(idx, hit) for idx, hit in enumerate(hits) if hit.get("sample_sha256", "").lower() == target_sha]
        if not candidates:
            console.print(f"[bold red]Sample with SHA256 '{target_sha}' not found in telemetry/hits.json.[/bold red]")
            return 1
        console.print(f"[*] Targeting specific sample: [bold cyan]{target_sha}[/bold cyan]")
    else:
        for idx, hit in enumerate(hits):
            vt_info = hit.get("vt_enrichment", {})
            positives = vt_info.get("positives", 0)
            vt_status = vt_info.get("vt_status")

            if mode == "all":
                candidates.append((idx, hit))
            elif mode == "zero-only":
                if positives == 0 or vt_status != "success":
                    candidates.append((idx, hit))

            # Only enforce limit for zero-only mode; 'all' refreshes every hit
            if mode != "all" and len(candidates) >= limit:
                break

    if not candidates:
        console.print(f"[green]No hits require refreshing under mode '{mode}'. Everything is up to date![/green]")
        return 0

    console.print(f"[*] Found [bold yellow]{len(candidates)}[/bold yellow] sample(s) to refresh (Mode: {mode}, Free-tier Delay: 15s/req)...")

    enricher = VirusTotalEnricher(
        api_key=settings.virustotal_api_key,
        rate_limit_seconds=settings.virustotal_config.get("rate_limit_seconds", 15.0),
    )

    updated_count = 0
    for i, (idx, hit) in enumerate(candidates, 1):
        sha256 = hit.get("sample_sha256")
        old_ratio = hit.get("vt_enrichment", {}).get("detection_ratio", "N/A")
        console.print(f"[{i}/{len(candidates)}] Querying VirusTotal for {sha256[:12]}... (Current Score: {old_ratio})")

        new_data = enricher.lookup_hash(sha256)
        if new_data.get("vt_status") == "success":
            new_ratio = new_data.get("detection_ratio")
            new_label = new_data.get("suggested_threat_label")
            console.print(f"  [bold green]Updated Score: {new_ratio} | Label: {new_label}[/bold green]")
            hits[idx]["vt_enrichment"] = new_data
            updated_count += 1
        elif new_data.get("vt_status") == "rate_limited":
            console.print("[bold red]VirusTotal rate limit / daily quota reached. Stopping early to preserve API quota.[/bold red]")
            break
        else:
            console.print(f"  [yellow]Status: {new_data.get('vt_status')} - {new_data.get('reason')}[/yellow]")

    # Save updated hits and re-generate stats, report, and dashboard data
    stats = reporter.load_stats()
    with open(settings.hits_file, "w", encoding="utf-8") as f:
        json.dump(hits, f, indent=2)

    reporter.generate_markdown_report(stats, hits, [])
    reporter.generate_dashboard_data(stats, hits)

    console.print(Panel(
        f"[bold green]VT Score Refresh Complete![/bold green]\n"
        f"* Samples Checked: [cyan]{len(candidates)}[/cyan]\n"
        f"* Successfully Updated: [bold green]{updated_count}[/bold green]\n"
        f"* Telemetry and Dashboard data refreshed."
    ))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    """Display current telemetry stats."""
    reporter = TelemetryReporter(
        hits_file=settings.hits_file,
        stats_file=settings.stats_file,
        report_file=settings.report_file,
    )
    stats = reporter.load_stats()
    hits = reporter.load_hits()

    table = Table(title="Yarafy Telemetry Overview")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="yellow")

    table.add_row("Total Scanned Samples", str(stats.get("total_scanned", 0)))
    table.add_row("Total Hits Recorded", str(stats.get("total_hits", 0)))
    table.add_row("Last Run Timestamp", str(stats.get("last_run", "N/A")))

    console.print(table)

    if stats.get("hits_by_source"):
        src_table = Table(title="Hits by Source Feed")
        src_table.add_column("Source Feed", style="blue")
        src_table.add_column("Detections", style="green")
        for s, c in sorted(stats["hits_by_source"].items(), key=lambda x: x[1], reverse=True):
            src_table.add_row(s, str(c))
        console.print(src_table)

    if stats.get("hits_by_rule"):
        rule_table = Table(title="Hits by YARA Rule")
        rule_table.add_column("Rule Name", style="magenta")
        rule_table.add_column("Detections", style="green")
        for r, c in sorted(stats["hits_by_rule"].items(), key=lambda x: x[1], reverse=True):
            rule_table.add_row(r, str(c))
        console.print(rule_table)

    return 0


def cmd_rule(args: argparse.Namespace) -> int:
    """Add, edit, or delete a YARA rule via CLI or workflow environment inputs."""
    reporter = TelemetryReporter(
        hits_file=settings.hits_file,
        stats_file=settings.stats_file,
        report_file=settings.report_file,
    )
    action = (getattr(args, "action", None) or os.getenv("RULE_ACTION", "")).strip()
    file_path = (getattr(args, "file_path", None) or os.getenv("RULE_FILE_PATH", "")).strip()
    rule_name = (getattr(args, "rule_name", None) or os.getenv("RULE_NAME", "")).strip()
    rule_code = getattr(args, "rule_code", None)
    if rule_code is None:
        rule_code = os.getenv("RULE_CODE", "")
    purge_hits = bool(getattr(args, "purge_hits", False) or os.getenv("PURGE_HITS", "").lower() == "true")

    try:
        res = reporter.manage_rule(
            action=action,
            file_path=file_path,
            rule_name=rule_name,
            rule_code=rule_code,
            purge_hits=purge_hits,
            active_platforms=settings.active_platforms,
        )
        console.print(f"[bold green]Rule {res['action']} succeeded:[/bold green] {res}")
        return 0
    except Exception as e:
        console.print(f"[bold red]Rule operation failed:[/bold red] {e}")
        return 1


def main():
    parser = argparse.ArgumentParser(
        prog="yarafy",
        description="Automated YARA Hunting & Telemetry Pipeline",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Lint
    subparsers.add_parser("lint", help="Validate and test YARA rules for syntax errors")

    # Hunt (MalwareBazaar)
    hunt_parser = subparsers.add_parser("hunt", help="Execute hunting against MalwareBazaar")
    hunt_parser.add_argument("--platform", type=str, default="all", choices=["macos", "windows", "linux", "non-pe", "all"], help="Target platform (macos, windows, linux, non-pe, all)")
    hunt_parser.add_argument("--tags", type=str, default=None, help="Comma-separated MalwareBazaar tags to hunt (e.g. AMOS,ClickFix)")
    hunt_parser.add_argument("--file-type", type=str, default=None, help="Specific file type (e.g. macho, dmg, exe, elf, script)")
    hunt_parser.add_argument("--signature", type=str, default=None, help="Malware family signature to search (e.g. AMOS, Lumma, Mirai)")
    hunt_parser.add_argument("--limit", type=int, default=25, help="Number of samples to fetch per query (default: 25)")

    # Refresh VT scores
    refresh_parser = subparsers.add_parser("refresh-vt", help="Refresh historical VirusTotal detection scores for past hits")
    refresh_parser.add_argument("--sha256", type=str, default=None, help="Target specific sample SHA256 to refresh instead of a batch")
    refresh_parser.add_argument("--mode", type=str, default="zero-only", choices=["zero-only", "all"], help="Refresh mode: zero-only (default) or all")
    refresh_parser.add_argument("--limit", type=int, default=20, help="Max number of past hits to re-query (default: 20)")

    # Dashboard
    dash_parser = subparsers.add_parser("dashboard", help="Launch interactive telemetry visualization dashboard in browser")
    dash_parser.add_argument("--port", type=int, default=8080, help="Port for local web server (default: 8080)")

    # Local scan
    scan_parser = subparsers.add_parser("scan-local", help="Scan a local file or folder with YARA rules")
    scan_parser.add_argument("target", help="Path to local file or directory to scan")
    scan_parser.add_argument("--platform", type=str, default="all", choices=["macos", "windows", "linux", "non-pe", "all"], help="Platform rules to scan with (default: all)")
    scan_parser.add_argument("--record", action="store_true", help="Record hits to telemetry database and dashboard")

    # Stats
    subparsers.add_parser("stats", help="Display telemetry statistics")

    # Rule management (add / edit / delete)
    rule_parser = subparsers.add_parser("rule", help="Add, edit, or delete a YARA rule and sync dashboard data")
    rule_parser.add_argument("--action", type=str, choices=["add", "edit", "delete"], default=None)
    rule_parser.add_argument("--file-path", type=str, default=None)
    rule_parser.add_argument("--rule-name", type=str, default=None)
    rule_parser.add_argument("--rule-code", type=str, default=None)
    rule_parser.add_argument("--purge-hits", action="store_true")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "lint":
        sys.exit(cmd_lint(args))
    elif args.command == "hunt":
        sys.exit(cmd_hunt(args))
    elif args.command == "refresh-vt":
        sys.exit(cmd_refresh_vt(args))
    elif args.command == "dashboard":
        sys.exit(cmd_dashboard(args))
    elif args.command == "scan-local":
        sys.exit(cmd_scan_local(args))
    elif args.command == "stats":
        sys.exit(cmd_stats(args))
    elif args.command == "rule":
        sys.exit(cmd_rule(args))


if __name__ == "__main__":
    main()
