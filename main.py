"""
V16 Beacon Privacy Auditor - CLI Entry Point

Beautiful console interface for monitoring DGT V16 beacons
and identifying potential privacy leaks in residential areas.
"""

import argparse
import asyncio
import os
import signal
import sys
from datetime import datetime
from typing import Optional

from dotenv import load_dotenv
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from analyzer import LocationClassifier, MockLocationClassifier
from database import (
    AsyncSessionLocal,
    create_monitoring_session,
    get_or_create_beacon,
    init_database,
    record_event,
)
from models import LocationType, ProcessedBeacon, ScanStatistics
from scraper import BeaconScanner, MockBeaconScanner

# Load environment variables
load_dotenv()

# Rich console for beautiful output
console = Console()


class V16Monitor:
    """
    Main monitoring orchestrator for V16 beacon privacy analysis.
    
    Coordinates scanning, classification, and database operations
    with beautiful console output.
    """
    
    def __init__(
        self,
        scan_interval: int = 60,
        use_mock: bool = False,
    ):
        """
        Initialize the monitor.
        
        Args:
            scan_interval: Seconds between scans
            use_mock: Use mock data for testing (no real API calls)
        """
        self.scan_interval = scan_interval
        self.use_mock = use_mock
        
        # Will be initialized in run()
        self._scanner: Optional[BeaconScanner] = None
        self._classifier: Optional[LocationClassifier] = None
        self._running = False
        self._session_id: Optional[int] = None
        
        # Statistics
        self._total_scans = 0
        self._total_beacons_seen = 0
        self._total_suspicious = 0
        self._suspicious_history: list[ProcessedBeacon] = []
    
    def _create_status_table(self, stats: Optional[ScanStatistics] = None) -> Table:
        """Create a status table for the console."""
        table = Table(
            title="🔍 V16 Beacon Monitor",
            show_header=True,
            header_style="bold cyan",
        )
        
        table.add_column("Metric", style="dim")
        table.add_column("Value", justify="right")
        
        table.add_row("Total Scans", str(self._total_scans))
        table.add_row("Beacons Tracked", str(self._total_beacons_seen))
        table.add_row(
            "🔴 Suspicious Found", 
            f"[bold red]{self._total_suspicious}[/bold red]"
        )
        
        if stats:
            table.add_row("─" * 15, "─" * 10)
            table.add_row("Last Scan - Total", str(stats.total_beacons))
            table.add_row("Last Scan - New", str(stats.new_beacons))
            table.add_row("Last Scan - Moved", str(stats.moved_beacons))
            table.add_row("Last Scan - Duration", f"{stats.scan_duration_seconds:.2f}s")
        
        return table
    
    def _create_suspicious_table(self) -> Table:
        """Create table of suspicious beacons found."""
        table = Table(
            title="⚠️ SUSPICIOUS BEACONS (Residential Locations)",
            show_header=True,
            header_style="bold red",
            border_style="red",
        )
        
        table.add_column("ID (Anon)", style="dim", width=12)
        table.add_column("Coordinates", width=22)
        table.add_column("Address", width=40)
        table.add_column("Time", width=10)
        
        # Show last 10 suspicious beacons
        for beacon in self._suspicious_history[-10:]:
            table.add_row(
                beacon.anonymous_id[:10] + "...",
                f"{beacon.latitude:.5f}, {beacon.longitude:.5f}",
                beacon.address_guess[:38] + "..." if len(beacon.address_guess) > 40 else beacon.address_guess,
                beacon.event_timestamp.strftime("%H:%M:%S"),
            )
        
        return table
    
    def _print_alert(self, beacon: ProcessedBeacon) -> None:
        """Print a red alert for suspicious beacon."""
        alert_text = Text()
        alert_text.append("\n🚨 ", style="bold red")
        alert_text.append("RESIDENTIAL BEACON DETECTED!", style="bold red blink")
        alert_text.append("\n")
        alert_text.append(f"   ID: {beacon.anonymous_id[:16]}...\n", style="yellow")
        alert_text.append(f"   Location: {beacon.latitude:.6f}, {beacon.longitude:.6f}\n", style="white")
        alert_text.append(f"   Address: {beacon.address_guess}\n", style="cyan")
        
        console.print(Panel(
            alert_text,
            border_style="red",
            title="⚠️ PRIVACY CONCERN",
        ))
    
    async def _process_scan_results(
        self,
        processed_beacons: list[ProcessedBeacon],
        stats: ScanStatistics,
    ) -> None:
        """Process and store scan results in database."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                # Get or create monitoring session
                from sqlalchemy import select
                from database import MonitoringSession
                
                if self._session_id:
                    result = await session.execute(
                        select(MonitoringSession).where(
                            MonitoringSession.id == self._session_id
                        )
                    )
                    monitoring_session = result.scalar_one()
                else:
                    monitoring_session = await create_monitoring_session(session)
                    self._session_id = monitoring_session.id
                
                for beacon in processed_beacons:
                    # Get or create beacon record
                    db_beacon, is_new = await get_or_create_beacon(
                        session, 
                        beacon.anonymous_id
                    )
                    
                    if is_new:
                        self._total_beacons_seen += 1
                    
                    # Record the event
                    await record_event(
                        session=session,
                        beacon=db_beacon,
                        monitoring_session=monitoring_session,
                        latitude=beacon.latitude,
                        longitude=beacon.longitude,
                        location_type=beacon.location_type,
                        address_guess=beacon.address_guess,
                        is_suspicious=beacon.is_suspicious,
                        raw_osm_type=beacon.raw_geocoding_type,
                    )
                    
                    # Track suspicious beacons
                    if beacon.is_suspicious:
                        self._total_suspicious += 1
                        self._suspicious_history.append(beacon)
                        self._print_alert(beacon)
                
                # Update session totals
                monitoring_session.total_beacons_found = self._total_beacons_seen
    
    async def run_scan(self) -> ScanStatistics:
        """Run a single scan cycle."""
        self._total_scans += 1
        
        # Fetch beacons
        beacons_to_process, stats = await self._scanner.scan_once()
        
        if beacons_to_process:
            # Classify locations
            processed = await self._classifier.process_batch(beacons_to_process)
            
            # Update statistics
            stats.suspicious_count = sum(1 for b in processed if b.is_suspicious)
            stats.road_count = sum(
                1 for b in processed 
                if b.location_type == LocationType.ROAD
            )
            stats.unknown_count = sum(
                1 for b in processed 
                if b.location_type == LocationType.UNKNOWN
            )
            
            # Store results
            await self._process_scan_results(processed, stats)
        
        return stats
    
    async def run(self) -> None:
        """
        Main monitoring loop.
        
        Runs until interrupted with Ctrl+C.
        """
        # Initialize database
        console.print("[cyan]Initializing database...[/cyan]")
        await init_database()
        
        # Create scanner and classifier
        if self.use_mock:
            console.print("[yellow]⚠️ Running in MOCK mode (no real API calls)[/yellow]")
            self._scanner = MockBeaconScanner()
            self._classifier = MockLocationClassifier()
        else:
            self._scanner = BeaconScanner()
            self._classifier = LocationClassifier()
        
        self._running = True
        
        console.print(Panel(
            "[bold green]V16 Beacon Privacy Auditor Started[/bold green]\n"
            f"Scan interval: {self.scan_interval} seconds\n"
            "Press Ctrl+C to stop",
            title="🚀 Monitor Active",
            border_style="green",
        ))
        
        try:
            async with self._scanner:
                while self._running:
                    try:
                        # Run scan with progress indicator
                        with Progress(
                            SpinnerColumn(),
                            TextColumn("[progress.description]{task.description}"),
                            console=console,
                            transient=True,
                        ) as progress:
                            progress.add_task("Scanning for beacons...", total=None)
                            stats = await self.run_scan()
                        
                        # Display status
                        console.print(self._create_status_table(stats))
                        
                        if self._suspicious_history:
                            console.print(self._create_suspicious_table())
                        
                        # Wait for next scan
                        console.print(
                            f"\n[dim]Next scan in {self.scan_interval} seconds... "
                            f"(Ctrl+C to stop)[/dim]\n"
                        )
                        await asyncio.sleep(self.scan_interval)
                        
                    except Exception as e:
                        console.print(f"[red]Scan error: {e}[/red]")
                        await asyncio.sleep(5)  # Brief pause before retry
                        
        except asyncio.CancelledError:
            pass
        finally:
            self._running = False
            await self._classifier.close()
            
            # Final summary
            console.print(Panel(
                f"[bold]Session Summary[/bold]\n"
                f"Total scans: {self._total_scans}\n"
                f"Unique beacons seen: {self._total_beacons_seen}\n"
                f"[red]Suspicious beacons found: {self._total_suspicious}[/red]",
                title="📊 Final Report",
                border_style="blue",
            ))
    
    def stop(self) -> None:
        """Signal the monitor to stop."""
        self._running = False


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="V16 Beacon Privacy Auditor - Monitor DGT beacons for privacy leaks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                    # Run with defaults
  python main.py --interval 30      # Scan every 30 seconds  
  python main.py --mock             # Use mock data for testing
        """,
    )
    
    parser.add_argument(
        "--interval", "-i",
        type=int,
        default=int(os.getenv("SCAN_INTERVAL_SECONDS", "60")),
        help="Scan interval in seconds (default: 60)",
    )
    
    parser.add_argument(
        "--mock", "-m",
        action="store_true",
        help="Use mock data for testing (no real API calls)",
    )
    
    parser.add_argument(
        "--version", "-v",
        action="version",
        version="V16 Privacy Auditor v1.0.0",
    )
    
    return parser.parse_args()


async def main() -> None:
    """Main entry point."""
    args = parse_args()
    
    # Create and run monitor
    monitor = V16Monitor(
        scan_interval=args.interval,
        use_mock=args.mock,
    )
    
    # Handle graceful shutdown
    loop = asyncio.get_event_loop()
    
    def signal_handler():
        console.print("\n[yellow]Shutting down...[/yellow]")
        monitor.stop()
    
    # Register signal handlers (Unix only)
    if sys.platform != "win32":
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, signal_handler)
    
    try:
        await monitor.run()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user[/yellow]")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
