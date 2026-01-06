"""
Async Beacon Scanner for V16 Privacy Auditor.

This module handles polling the DGT API endpoint, fetching active beacons,
and implementing delta-check logic to only process new/moved beacons.
"""

import asyncio
import hashlib
import os
from datetime import datetime
from typing import Optional

import aiohttp
from aiohttp import ClientTimeout
from dotenv import load_dotenv

from models import (
    BeaconAPIItem,
    BeaconAPIResponse,
    BeaconData,
    ScanStatistics,
)

# Load environment variables
load_dotenv()


class BeaconScanner:
    """
    Async scanner for fetching V16 beacons from DGT API.
    
    Features:
    - Configurable retry logic with exponential backoff
    - Delta checking to only process new/moved beacons
    - Rate limiting to respect API constraints
    - Graceful error handling
    """
    
    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        max_retries: int = 3,
        timeout: int = 30,
        movement_threshold_meters: float = 50.0,
    ):
        """
        Initialize the beacon scanner.
        
        Args:
            api_url: DGT API endpoint URL
            api_key: Optional API key for authentication
            max_retries: Maximum number of retry attempts
            timeout: Request timeout in seconds
            movement_threshold_meters: Minimum movement to consider a beacon as "moved"
        """
        self.api_url = api_url or os.getenv(
            "DGT_API_URL", 
            "https://api.dgt.es/v1/beacons/active"
        )
        self.api_key = api_key or os.getenv("DGT_API_KEY")
        self.max_retries = max_retries
        self.timeout = ClientTimeout(total=timeout)
        self.movement_threshold = movement_threshold_meters
        
        # State tracking for delta checks
        self._last_beacons: dict[str, tuple[float, float]] = {}
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self) -> "BeaconScanner":
        """Async context manager entry."""
        self._session = aiohttp.ClientSession(timeout=self.timeout)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        if self._session:
            await self._session.close()
            self._session = None
    
    def _get_headers(self) -> dict[str, str]:
        """Build request headers."""
        headers = {
            "Accept": "application/json",
            "User-Agent": "V16PrivacyAuditor/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers
    
    @staticmethod
    def anonymize_id(original_id: str) -> str:
        """
        Create anonymous hash of beacon ID for privacy.
        
        Uses SHA-256 to create a consistent but non-reversible ID.
        """
        return hashlib.sha256(original_id.encode()).hexdigest()[:32]
    
    @staticmethod
    def haversine_distance(
        lat1: float, lon1: float, 
        lat2: float, lon2: float
    ) -> float:
        """
        Calculate distance between two coordinates in meters.
        
        Uses the Haversine formula for spherical earth approximation.
        """
        from math import radians, sin, cos, sqrt, atan2
        
        R = 6371000  # Earth's radius in meters
        
        lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        
        a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
        c = 2 * atan2(sqrt(a), sqrt(1-a))
        
        return R * c
    
    async def fetch_active_beacons(self) -> BeaconAPIResponse:
        """
        Fetch active beacons from DGT API with retry logic.
        
        Implements exponential backoff on failures.
        
        Returns:
            BeaconAPIResponse with list of active beacons
            
        Raises:
            aiohttp.ClientError: After all retries exhausted
        """
        if not self._session:
            raise RuntimeError("Scanner not initialized. Use 'async with' context manager.")
        
        last_error: Optional[Exception] = None
        
        for attempt in range(self.max_retries):
            try:
                async with self._session.get(
                    self.api_url,
                    headers=self._get_headers(),
                ) as response:
                    response.raise_for_status()
                    data = await response.json()
                    
                    # Validate and parse response
                    return BeaconAPIResponse.model_validate(data)
                    
            except aiohttp.ClientResponseError as e:
                last_error = e
                if e.status == 429:  # Rate limited
                    wait_time = 2 ** attempt * 5  # Longer wait for rate limits
                elif e.status >= 500:  # Server error
                    wait_time = 2 ** attempt
                else:
                    raise  # Don't retry client errors (4xx except 429)
                    
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_error = e
                wait_time = 2 ** attempt
            
            if attempt < self.max_retries - 1:
                await asyncio.sleep(wait_time)
        
        # All retries exhausted
        raise last_error or RuntimeError("Failed to fetch beacons")
    
    def get_delta(
        self, 
        current_beacons: list[BeaconAPIItem]
    ) -> tuple[list[BeaconData], list[BeaconData]]:
        """
        Compare current beacons against last scan for delta detection.
        
        Returns only beacons that are:
        - New (not seen in previous scan)
        - Moved (position changed beyond threshold)
        
        Args:
            current_beacons: List of beacons from current API response
            
        Returns:
            Tuple of (new_beacons, moved_beacons)
        """
        new_beacons: list[BeaconData] = []
        moved_beacons: list[BeaconData] = []
        
        current_state: dict[str, tuple[float, float]] = {}
        
        for beacon in current_beacons:
            anon_id = self.anonymize_id(beacon.id)
            current_pos = (beacon.latitude, beacon.longitude)
            current_state[anon_id] = current_pos
            
            beacon_data = BeaconData(
                anonymous_id=anon_id,
                latitude=beacon.latitude,
                longitude=beacon.longitude,
                original_timestamp=beacon.timestamp,
            )
            
            if anon_id not in self._last_beacons:
                # New beacon
                new_beacons.append(beacon_data)
            else:
                # Check if moved
                last_pos = self._last_beacons[anon_id]
                distance = self.haversine_distance(
                    last_pos[0], last_pos[1],
                    current_pos[0], current_pos[1]
                )
                
                if distance >= self.movement_threshold:
                    moved_beacons.append(beacon_data)
        
        # Update state for next delta check
        self._last_beacons = current_state
        
        return new_beacons, moved_beacons
    
    async def scan_once(self) -> tuple[list[BeaconData], ScanStatistics]:
        """
        Perform a single scan cycle.
        
        Fetches beacons, performs delta check, and returns
        only beacons that need processing.
        
        Returns:
            Tuple of (beacons_to_process, statistics)
        """
        start_time = datetime.utcnow()
        
        try:
            response = await self.fetch_active_beacons()
            new_beacons, moved_beacons = self.get_delta(response.beacons)
            
            all_beacons = new_beacons + moved_beacons
            
            stats = ScanStatistics(
                total_beacons=response.count,
                new_beacons=len(new_beacons),
                moved_beacons=len(moved_beacons),
                scan_duration_seconds=(datetime.utcnow() - start_time).total_seconds(),
            )
            
            return all_beacons, stats
            
        except Exception as e:
            stats = ScanStatistics(
                scan_duration_seconds=(datetime.utcnow() - start_time).total_seconds(),
            )
            raise


class MockBeaconScanner(BeaconScanner):
    """
    Mock scanner for testing without hitting real API.
    
    Generates synthetic beacon data for development.
    """
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._mock_beacons: list[BeaconAPIItem] = []
        self._generate_mock_data()
    
    def _generate_mock_data(self) -> None:
        """Generate synthetic beacon data around Madrid."""
        import random
        
        # Madrid center coordinates
        base_lat, base_lon = 40.4168, -3.7038
        
        locations = [
            # Highways (should NOT be suspicious)
            ("highway_m30_1", base_lat + 0.05, base_lon + 0.02),
            ("highway_m40_1", base_lat + 0.08, base_lon - 0.05),
            
            # Residential areas (SHOULD be suspicious)
            ("residential_1", base_lat + 0.01, base_lon + 0.005),
            ("residential_2", base_lat - 0.02, base_lon + 0.01),
            
            # Unknown areas
            ("unknown_1", base_lat + 0.03, base_lon - 0.02),
        ]
        
        for beacon_id, lat, lon in locations:
            # Add some noise
            lat += random.uniform(-0.001, 0.001)
            lon += random.uniform(-0.001, 0.001)
            
            self._mock_beacons.append(BeaconAPIItem(
                id=beacon_id,
                lat=lat,
                lon=lon,
                timestamp=datetime.utcnow(),
                status="active",
            ))
    
    async def fetch_active_beacons(self) -> BeaconAPIResponse:
        """Return mock beacon data."""
        await asyncio.sleep(0.1)  # Simulate network delay
        
        return BeaconAPIResponse(
            success=True,
            count=len(self._mock_beacons),
            beacons=self._mock_beacons,
            timestamp=datetime.utcnow(),
        )
