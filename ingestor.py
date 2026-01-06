"""
Ingestion Engine for Dynamic Blackspot Collector.

24/7 polling engine that tracks V16 beacon incident lifecycles
using the sessionizer pattern to avoid duplicate rows.
"""

import argparse
import asyncio
import logging
import signal
import sys
from datetime import datetime
from typing import Optional

import aiohttp
from aiohttp import ClientTimeout

from config import config
from db_manager import db_manager, IncidentORM
from models import BeaconAPIItem, BeaconAPIResponse, IngestionStats, IncidentStatus

# =============================================================================
# Logging Setup
# =============================================================================

def setup_logging() -> logging.Logger:
    """Configure logging with file and console handlers."""
    logger = logging.getLogger("ingestor")
    logger.setLevel(getattr(logging, config.logging.log_level))
    
    # File handler
    file_handler = logging.FileHandler(config.logging.log_file)
    file_handler.setFormatter(logging.Formatter(config.logging.log_format))
    logger.addHandler(file_handler)
    
    # Console handler
    if config.logging.console_logging:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s"
        ))
        logger.addHandler(console_handler)
    
    return logger


logger = setup_logging()


# =============================================================================
# API Client
# =============================================================================

class BeaconAPIClient:
    """
    Async client for fetching beacons from DGT API.
    """
    
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: int = 30,
        max_retries: int = 3,
    ):
        self.base_url = base_url or config.api.base_url
        self.api_key = api_key or config.api.api_key
        self.timeout = ClientTimeout(total=timeout)
        self.max_retries = max_retries
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self) -> "BeaconAPIClient":
        self._session = aiohttp.ClientSession(timeout=self.timeout)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._session:
            await self._session.close()
    
    def _get_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": config.api.user_agent,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers
    
    async def fetch_beacons(self) -> list[BeaconAPIItem]:
        """
        Fetch current active beacons from API.
        
        Returns:
            List of BeaconAPIItem objects
        """
        if not self._session:
            raise RuntimeError("Client not initialized. Use 'async with' context.")
        
        last_error: Optional[Exception] = None
        
        for attempt in range(self.max_retries):
            try:
                async with self._session.get(
                    self.base_url,
                    headers=self._get_headers(),
                ) as response:
                    response.raise_for_status()
                    data = await response.json()
                    
                    # Parse response
                    parsed = BeaconAPIResponse.model_validate(data)
                    return parsed.beacons
                    
            except aiohttp.ClientResponseError as e:
                last_error = e
                if e.status == 429:
                    wait_time = 2 ** attempt * 5
                elif e.status >= 500:
                    wait_time = 2 ** attempt
                else:
                    raise
                    
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_error = e
                wait_time = 2 ** attempt
            
            if attempt < self.max_retries - 1:
                logger.warning(f"API request failed, retry {attempt + 1}/{self.max_retries}")
                await asyncio.sleep(wait_time)
        
        raise last_error or RuntimeError("Failed to fetch beacons")


class MockBeaconAPIClient(BeaconAPIClient):
    """Mock client for testing without hitting real API."""
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._cycle = 0
    
    async def fetch_beacons(self) -> list[BeaconAPIItem]:
        """Return synthetic beacon data that changes over time."""
        await asyncio.sleep(0.1)  # Simulate network delay
        
        self._cycle += 1
        
        # Base beacons (always present)
        beacons = [
            BeaconAPIItem(id="beacon_001", lat=40.4168, lon=-3.7038),  # Madrid
            BeaconAPIItem(id="beacon_002", lat=41.3851, lon=2.1734),   # Barcelona
        ]
        
        # Intermittent beacon (appears/disappears)
        if self._cycle % 3 != 0:
            beacons.append(
                BeaconAPIItem(id="beacon_003", lat=39.4699, lon=-0.3763)  # Valencia
            )
        
        # New beacon after 5 cycles
        if self._cycle > 5:
            beacons.append(
                BeaconAPIItem(id="beacon_004", lat=37.3891, lon=-5.9845)  # Sevilla
            )
        
        # Short-lived beacon (appears for 2 cycles)
        if 10 <= self._cycle <= 12:
            beacons.append(
                BeaconAPIItem(id="beacon_005", lat=43.2630, lon=-2.9350)  # Bilbao
            )
        
        logger.debug(f"Mock API cycle {self._cycle}: {len(beacons)} beacons")
        return beacons


# =============================================================================
# Ingestion Engine
# =============================================================================

class IngestionEngine:
    """
    Main ingestion engine for 24/7 beacon tracking.
    
    Implements the sessionizer pattern:
    1. Fetch current beacons from API
    2. Update existing active incidents (last_seen_time)
    3. Create new incidents for new beacons
    4. Close incidents for disappeared beacons
    """
    
    def __init__(
        self,
        poll_interval: int = 60,
        use_mock: bool = False,
    ):
        self.poll_interval = poll_interval
        self.use_mock = use_mock
        self._running = False
        self._stats_hourly: list[IngestionStats] = []
    
    async def run_once(self) -> IngestionStats:
        """
        Execute a single ingestion cycle.
        
        Returns:
            IngestionStats for this cycle
        """
        start_time = datetime.utcnow()
        stats = IngestionStats(poll_timestamp=start_time)
        
        # Fetch beacons from API
        client_class = MockBeaconAPIClient if self.use_mock else BeaconAPIClient
        
        async with client_class() as client:
            try:
                beacons = await client.fetch_beacons()
                stats.beacons_in_api = len(beacons)
            except Exception as e:
                logger.error(f"Failed to fetch beacons: {e}")
                return stats
        
        # Process with database
        with db_manager.get_session() as session:
            now = datetime.utcnow()
            
            # Get current active incidents
            active_incidents = db_manager.get_active_incidents(session)
            
            # Build set of current beacon UUIDs
            current_uuids = set()
            
            # Process each beacon from API
            for beacon in beacons:
                current_uuids.add(beacon.id)
                
                incident, is_new = db_manager.upsert_incident(
                    session=session,
                    beacon_uuid=beacon.id,
                    latitude=beacon.latitude,
                    longitude=beacon.longitude,
                    active_incidents=active_incidents,
                    now=now,
                )
                
                if is_new:
                    stats.incidents_created += 1
                    logger.info(f"New incident: {beacon.id} at ({beacon.latitude:.4f}, {beacon.longitude:.4f})")
                else:
                    stats.incidents_updated += 1
            
            # Close stale incidents (beacons that disappeared)
            stats.incidents_closed = db_manager.close_stale_incidents(
                session=session,
                current_beacon_uuids=current_uuids,
                active_incidents=active_incidents,
                now=now,
            )
            
            # Commit all changes
            session.commit()
            
            # Get final active count
            stats.active_incidents = len(db_manager.get_active_incidents(session))
        
        stats.poll_duration_seconds = (datetime.utcnow() - start_time).total_seconds()
        
        logger.info(
            f"Poll complete: {stats.beacons_in_api} in API, "
            f"+{stats.incidents_created} new, "
            f"~{stats.incidents_updated} updated, "
            f"-{stats.incidents_closed} closed, "
            f"{stats.active_incidents} active"
        )
        
        return stats
    
    def _log_hourly_stats(self) -> None:
        """Log aggregated hourly statistics."""
        if not self._stats_hourly:
            return
        
        total_created = sum(s.incidents_created for s in self._stats_hourly)
        total_closed = sum(s.incidents_closed for s in self._stats_hourly)
        avg_active = sum(s.active_incidents for s in self._stats_hourly) / len(self._stats_hourly)
        
        logger.info(
            f"[HOURLY SUMMARY] "
            f"Polls: {len(self._stats_hourly)}, "
            f"Incidents opened: {total_created}, "
            f"Incidents closed: {total_closed}, "
            f"Avg active: {avg_active:.1f}"
        )
        
        self._stats_hourly.clear()
    
    async def run(self, duration_seconds: Optional[int] = None) -> None:
        """
        Run the ingestion loop.
        
        Args:
            duration_seconds: Optional max duration (None = run forever)
        """
        # Initialize database
        db_manager.init_database()
        
        self._running = True
        start_time = datetime.utcnow()
        last_hourly_log = start_time
        
        logger.info(f"Starting ingestion engine (interval: {self.poll_interval}s)")
        if self.use_mock:
            logger.warning("Running in MOCK mode - no real API calls")
        
        try:
            while self._running:
                # Run ingestion cycle
                stats = await self.run_once()
                self._stats_hourly.append(stats)
                
                # Hourly summary
                if (datetime.utcnow() - last_hourly_log).total_seconds() >= 3600:
                    self._log_hourly_stats()
                    last_hourly_log = datetime.utcnow()
                
                # Check duration limit
                if duration_seconds:
                    elapsed = (datetime.utcnow() - start_time).total_seconds()
                    if elapsed >= duration_seconds:
                        logger.info(f"Duration limit reached ({duration_seconds}s)")
                        break
                
                # Wait for next poll
                await asyncio.sleep(self.poll_interval)
                
        except asyncio.CancelledError:
            logger.info("Ingestion cancelled")
        finally:
            self._running = False
            self._log_hourly_stats()
            
            # Final stats
            with db_manager.get_session() as session:
                final_stats = db_manager.get_statistics(session)
                logger.info(f"Final stats: {final_stats}")
    
    def stop(self) -> None:
        """Signal the engine to stop."""
        self._running = False


# =============================================================================
# CLI Entry Point
# =============================================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Dynamic Blackspot Collector - 24/7 V16 Beacon Ingestion"
    )
    
    parser.add_argument(
        "--interval", "-i",
        type=int,
        default=config.ingestion.poll_interval_seconds,
        help=f"Polling interval in seconds (default: {config.ingestion.poll_interval_seconds})",
    )
    
    parser.add_argument(
        "--mock", "-m",
        action="store_true",
        help="Use mock data for testing",
    )
    
    parser.add_argument(
        "--duration", "-d",
        type=int,
        default=None,
        help="Maximum run duration in seconds (default: run forever)",
    )
    
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    
    engine = IngestionEngine(
        poll_interval=args.interval,
        use_mock=args.mock,
    )
    
    # Graceful shutdown
    loop = asyncio.get_event_loop()
    
    def signal_handler():
        logger.info("Shutdown signal received")
        engine.stop()
    
    if sys.platform != "win32":
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, signal_handler)
    
    try:
        await engine.run(duration_seconds=args.duration)
    except KeyboardInterrupt:
        logger.info("Interrupted by user")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
