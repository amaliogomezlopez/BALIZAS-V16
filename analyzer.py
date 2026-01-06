"""
Location Intelligence Layer for V16 Privacy Auditor.

This module handles reverse geocoding and location classification
to determine if a beacon is in a suspicious (residential) location.
"""

import asyncio
import os
from typing import Optional

from aiolimiter import AsyncLimiter
from dotenv import load_dotenv
from geopy.adapters import AioHTTPAdapter
from geopy.geocoders import Nominatim
from geopy.exc import GeocoderTimedOut, GeocoderServiceError

from models import BeaconData, GeocodingResult, LocationType, ProcessedBeacon

# Load environment variables
load_dotenv()


class LocationClassifier:
    """
    Classifies beacon locations using reverse geocoding.
    
    Uses OpenStreetMap's Nominatim service to determine if a location
    is residential (suspicious) or a highway/road (expected).
    
    Features:
    - Rate limiting to respect OSM usage policy (1 req/sec)
    - Caching to avoid duplicate lookups
    - Configurable classification rules
    """
    
    # OSM types that indicate residential locations (SUSPICIOUS)
    RESIDENTIAL_TYPES: set[str] = {
        "residential",
        "house",
        "building",
        "apartments",
        "detached",
        "terrace",
        "flat",
        "dormitory",
        "bungalow",
        "cabin",
        "farm",
        "farmhouse",
        "houseboat",
        "static_caravan",
        "garage",
        "garages",
        "parking",  # Private parking could be suspicious
    }
    
    # OSM types that indicate roads/highways (EXPECTED)
    ROAD_TYPES: set[str] = {
        "highway",
        "motorway",
        "motorway_link",
        "trunk",
        "trunk_link",
        "primary",
        "primary_link",
        "secondary",
        "secondary_link",
        "tertiary",
        "tertiary_link",
        "road",
        "unclassified",
        "service",
        "living_street",
        "pedestrian",
        "track",
        "bus_guideway",
        "escape",
        "raceway",
    }
    
    def __init__(
        self,
        user_agent: Optional[str] = None,
        rate_limit: float = 1.0,  # requests per second
        timeout: int = 10,
    ):
        """
        Initialize the location classifier.
        
        Args:
            user_agent: User agent string for Nominatim (required by OSM policy)
            rate_limit: Maximum requests per second
            timeout: Geocoding request timeout in seconds
        """
        self.user_agent = user_agent or os.getenv(
            "NOMINATIM_USER_AGENT",
            "V16PrivacyAuditor/1.0 (privacy-research@example.com)"
        )
        self.timeout = timeout
        
        # Rate limiter: 1 request per second by default (OSM requirement)
        self._rate_limiter = AsyncLimiter(rate_limit, 1.0)
        
        # Location cache: (lat, lon) -> GeocodingResult
        # Uses rounded coordinates to improve cache hits
        self._cache: dict[tuple[float, float], GeocodingResult] = {}
        self._cache_precision = 4  # Decimal places for rounding
        
        # Geocoder instance (created lazily)
        self._geocoder: Optional[Nominatim] = None
    
    def _round_coords(self, lat: float, lon: float) -> tuple[float, float]:
        """Round coordinates for cache key (reduces API calls)."""
        return (
            round(lat, self._cache_precision),
            round(lon, self._cache_precision),
        )
    
    async def _get_geocoder(self) -> Nominatim:
        """Get or create async geocoder instance."""
        if self._geocoder is None:
            self._geocoder = Nominatim(
                user_agent=self.user_agent,
                adapter_factory=AioHTTPAdapter,
                timeout=self.timeout,
            )
        return self._geocoder
    
    def _classify_osm_response(
        self, 
        raw_response: dict
    ) -> tuple[LocationType, bool]:
        """
        Classify location based on OSM response data.
        
        Args:
            raw_response: Raw response dict from Nominatim
            
        Returns:
            Tuple of (LocationType, is_suspicious)
        """
        # Extract type and class from response
        osm_type = raw_response.get("type", "").lower()
        osm_class = raw_response.get("class", "").lower()
        
        # Also check addresstype for better classification
        address_type = raw_response.get("addresstype", "").lower()
        
        # Combine all type indicators
        all_types = {osm_type, osm_class, address_type}
        
        # Check for residential indicators (SUSPICIOUS)
        if all_types & self.RESIDENTIAL_TYPES:
            return LocationType.RESIDENTIAL, True
        
        # Check for road indicators (EXPECTED)
        if all_types & self.ROAD_TYPES:
            return LocationType.ROAD, False
        
        # Check address components for additional clues
        address = raw_response.get("address", {})
        if any(key in address for key in ["house_number", "building", "residential"]):
            return LocationType.RESIDENTIAL, True
        if any(key in address for key in ["road", "highway", "motorway"]):
            return LocationType.ROAD, False
        
        # Unknown classification
        return LocationType.UNKNOWN, False
    
    async def classify_location(
        self, 
        latitude: float, 
        longitude: float
    ) -> GeocodingResult:
        """
        Classify a location using reverse geocoding.
        
        Args:
            latitude: Location latitude
            longitude: Location longitude
            
        Returns:
            GeocodingResult with classification and address
        """
        # Check cache first
        cache_key = self._round_coords(latitude, longitude)
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        # Rate limit before making request
        async with self._rate_limiter:
            try:
                geocoder = await self._get_geocoder()
                
                # Perform reverse geocoding
                location = await geocoder.reverse(
                    (latitude, longitude),
                    exactly_one=True,
                    addressdetails=True,
                    language="es",  # Spanish for DGT context
                )
                
                if location is None:
                    result = GeocodingResult(
                        address="Unknown location",
                        location_type=LocationType.UNKNOWN,
                        is_suspicious=False,
                    )
                else:
                    raw_data = location.raw
                    location_type, is_suspicious = self._classify_osm_response(raw_data)
                    
                    result = GeocodingResult(
                        address=location.address or "Unknown",
                        location_type=location_type,
                        is_suspicious=is_suspicious,
                        raw_type=raw_data.get("type"),
                        raw_class=raw_data.get("class"),
                    )
                
            except GeocoderTimedOut:
                result = GeocodingResult(
                    address="Geocoding timeout",
                    location_type=LocationType.UNKNOWN,
                    is_suspicious=False,
                )
                
            except GeocoderServiceError as e:
                result = GeocodingResult(
                    address=f"Geocoding error: {str(e)}",
                    location_type=LocationType.UNKNOWN,
                    is_suspicious=False,
                )
                
            except Exception as e:
                result = GeocodingResult(
                    address=f"Unexpected error: {str(e)}",
                    location_type=LocationType.UNKNOWN,
                    is_suspicious=False,
                )
        
        # Cache the result
        self._cache[cache_key] = result
        return result
    
    async def process_beacon(self, beacon: BeaconData) -> ProcessedBeacon:
        """
        Process a beacon and classify its location.
        
        Args:
            beacon: BeaconData to process
            
        Returns:
            ProcessedBeacon with classification
        """
        geo_result = await self.classify_location(
            beacon.latitude, 
            beacon.longitude
        )
        
        return ProcessedBeacon(
            anonymous_id=beacon.anonymous_id,
            latitude=beacon.latitude,
            longitude=beacon.longitude,
            location_type=geo_result.location_type,
            address_guess=geo_result.address,
            is_suspicious=geo_result.is_suspicious,
            raw_geocoding_type=geo_result.raw_type,
        )
    
    async def process_batch(
        self, 
        beacons: list[BeaconData],
        concurrency: int = 1,  # Keep at 1 to respect rate limits
    ) -> list[ProcessedBeacon]:
        """
        Process multiple beacons with controlled concurrency.
        
        Args:
            beacons: List of beacons to process
            concurrency: Maximum concurrent requests (respect rate limits!)
            
        Returns:
            List of ProcessedBeacon objects
        """
        semaphore = asyncio.Semaphore(concurrency)
        
        async def process_with_semaphore(beacon: BeaconData) -> ProcessedBeacon:
            async with semaphore:
                return await self.process_beacon(beacon)
        
        tasks = [process_with_semaphore(b) for b in beacons]
        return await asyncio.gather(*tasks)
    
    def get_cache_stats(self) -> dict[str, int]:
        """Return cache statistics."""
        return {
            "cache_size": len(self._cache),
            "residential_cached": sum(
                1 for r in self._cache.values() 
                if r.location_type == LocationType.RESIDENTIAL
            ),
            "road_cached": sum(
                1 for r in self._cache.values() 
                if r.location_type == LocationType.ROAD
            ),
        }
    
    async def close(self) -> None:
        """Close the geocoder session."""
        if self._geocoder:
            # geopy's async adapter handles cleanup
            self._geocoder = None


class MockLocationClassifier(LocationClassifier):
    """
    Mock classifier for testing without hitting real geocoding API.
    """
    
    async def classify_location(
        self, 
        latitude: float, 
        longitude: float
    ) -> GeocodingResult:
        """
        Return mock classification based on coordinate patterns.
        
        For testing:
        - Lat with .01-.03 decimal = residential (suspicious)
        - Lat with .05+ decimal = highway
        - Otherwise = unknown
        """
        await asyncio.sleep(0.05)  # Simulate API delay
        
        lat_decimal = abs(latitude) % 1
        
        if 0.01 <= lat_decimal <= 0.03:
            return GeocodingResult(
                address="Calle Ficticia 123, Madrid (MOCK)",
                location_type=LocationType.RESIDENTIAL,
                is_suspicious=True,
                raw_type="residential",
            )
        elif lat_decimal >= 0.05:
            return GeocodingResult(
                address="Autovía M-30, Madrid (MOCK)",
                location_type=LocationType.ROAD,
                is_suspicious=False,
                raw_type="highway",
            )
        else:
            return GeocodingResult(
                address="Ubicación desconocida (MOCK)",
                location_type=LocationType.UNKNOWN,
                is_suspicious=False,
                raw_type="unknown",
            )
