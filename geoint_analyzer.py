"""
GeoINT Analyzer - Privacy Risk Detection Module.

Analyzes beacon locations using reverse geocoding to identify
potential privacy leaks (beacons in residential areas).

Usage:
    python geoint_analyzer.py --analyze
    python geoint_analyzer.py --report
"""

import argparse
import asyncio
import logging
import os
from datetime import datetime
from typing import Optional

from geopy.adapters import AioHTTPAdapter
from geopy.geocoders import Nominatim
from geopy.exc import GeocoderTimedOut, GeocoderServiceError
from aiolimiter import AsyncLimiter
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from db import db_manager, BeaconNormalized, PrivacyLeak, LocationRisk

# Load environment
load_dotenv(".env.captured")

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("geoint")

# Rich console
console = Console()


# =============================================================================
# Configuration
# =============================================================================

# Address types that indicate HIGH privacy risk
HIGH_RISK_TYPES = {
    "residential", "house", "detached", "semidetached_house",
    "apartments", "apartment", "flat", "terrace",
    "building", "dormitory", "bungalow", "cabin",
    "garage", "garages", "parking",  # Private parking
    "farm", "farmhouse",
}

# Address types that indicate MEDIUM risk (commercial/unknown)
MEDIUM_RISK_TYPES = {
    "commercial", "retail", "office", "industrial",
    "warehouse", "construction",
}

# Safe types (roads/highways - expected location for V16)
SAFE_TYPES = {
    "highway", "motorway", "trunk", "primary", "secondary",
    "tertiary", "road", "service", "unclassified",
    "motorway_link", "trunk_link", "primary_link",
    "living_street", "pedestrian", "track",
}


# =============================================================================
# GeoINT Analyzer
# =============================================================================

class GeoINTAnalyzer:
    """
    Analyzes beacon coordinates for privacy risks.
    """
    
    def __init__(
        self,
        rate_limit: float = 1.0,  # Nominatim: 1 req/sec
        user_agent: str = "V16PrivacyAuditor/2.0",
    ):
        self.user_agent = user_agent
        self._rate_limiter = AsyncLimiter(rate_limit, 1.0)
        self._geocoder: Optional[Nominatim] = None
        
        # Cache to avoid duplicate lookups
        self._cache: dict[tuple[float, float], dict] = {}
        self._cache_precision = 4  # Round to 4 decimal places (~11m)
    
    async def _get_geocoder(self) -> Nominatim:
        """Get or create async geocoder."""
        if self._geocoder is None:
            self._geocoder = Nominatim(
                user_agent=self.user_agent,
                adapter_factory=AioHTTPAdapter,
                timeout=10,
            )
        return self._geocoder
    
    def _round_coords(self, lat: float, lon: float) -> tuple[float, float]:
        """Round coordinates for cache key."""
        return (
            round(lat, self._cache_precision),
            round(lon, self._cache_precision),
        )
    
    def _classify_risk(self, osm_type: str, osm_class: str) -> str:
        """Classify risk level based on OSM data."""
        combined = {osm_type.lower(), osm_class.lower()}
        
        if combined & HIGH_RISK_TYPES:
            return LocationRisk.HIGH.value
        elif combined & MEDIUM_RISK_TYPES:
            return LocationRisk.MEDIUM.value
        elif combined & SAFE_TYPES:
            return LocationRisk.LOW.value
        else:
            return LocationRisk.MEDIUM.value
    
    async def analyze_location(
        self, 
        latitude: float, 
        longitude: float
    ) -> dict:
        """
        Reverse geocode and classify a location.
        
        Returns dict with address, type, and risk level.
        """
        cache_key = self._round_coords(latitude, longitude)
        
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        result = {
            "address": "Unknown",
            "address_type": "unknown",
            "osm_type": "",
            "osm_class": "",
            "risk_level": LocationRisk.MEDIUM.value,
            "is_residential": False,
        }
        
        async with self._rate_limiter:
            try:
                geocoder = await self._get_geocoder()
                location = await geocoder.reverse(
                    (latitude, longitude),
                    exactly_one=True,
                    addressdetails=True,
                    language="es",
                )
                
                if location:
                    raw = location.raw
                    result["address"] = location.address or "Unknown"
                    result["osm_type"] = raw.get("type", "")
                    result["osm_class"] = raw.get("class", "")
                    result["address_type"] = raw.get("addresstype", result["osm_type"])
                    
                    risk = self._classify_risk(result["osm_type"], result["osm_class"])
                    result["risk_level"] = risk
                    result["is_residential"] = risk in [LocationRisk.HIGH.value, LocationRisk.CRITICAL.value]
                    
            except (GeocoderTimedOut, GeocoderServiceError) as e:
                logger.warning(f"Geocoding error: {e}")
            except Exception as e:
                logger.error(f"Unexpected error: {e}")
        
        self._cache[cache_key] = result
        return result
    
    async def analyze_beacons(self, limit: int = 100) -> list[dict]:
        """
        Analyze beacon locations from database.
        
        Returns list of analyzed beacons with risk classifications.
        """
        session = db_manager.get_session()
        
        try:
            # Get distinct beacon locations
            beacons = session.query(BeaconNormalized).filter(
                BeaconNormalized.is_active == True
            ).limit(limit).all()
            
            results = []
            
            console.print(f"\n🔍 Analyzing {len(beacons)} beacon locations...")
            
            for i, beacon in enumerate(beacons):
                geo_result = await self.analyze_location(
                    beacon.latitude,
                    beacon.longitude,
                )
                
                result = {
                    "beacon_uuid": beacon.beacon_uuid,
                    "latitude": beacon.latitude,
                    "longitude": beacon.longitude,
                    **geo_result,
                }
                results.append(result)
                
                # Store privacy leaks
                if geo_result["is_residential"]:
                    db_manager.insert_privacy_leak(
                        session,
                        beacon_uuid=beacon.beacon_uuid,
                        latitude=beacon.latitude,
                        longitude=beacon.longitude,
                        address=geo_result["address"],
                        address_type=geo_result["address_type"],
                        risk_level=geo_result["risk_level"],
                    )
                    
                    console.print(
                        f"  🔴 [{i+1}/{len(beacons)}] RESIDENTIAL: "
                        f"{beacon.beacon_uuid[:12]}... @ {geo_result['address'][:50]}..."
                    )
                else:
                    if geo_result["risk_level"] == LocationRisk.LOW.value:
                        emoji = "✅"
                    else:
                        emoji = "🟡"
                    console.print(
                        f"  {emoji} [{i+1}/{len(beacons)}] {geo_result['address_type']}: "
                        f"{beacon.beacon_uuid[:12]}..."
                    )
            
            session.commit()
            return results
            
        finally:
            session.close()
    
    async def close(self):
        self._geocoder = None


# =============================================================================
# Report Generator
# =============================================================================

def generate_report():
    """Generate a summary report of privacy leaks."""
    session = db_manager.get_session()
    
    try:
        # Get statistics
        stats = db_manager.get_statistics(session)
        
        # Get privacy leaks
        leaks = session.query(PrivacyLeak).order_by(
            PrivacyLeak.detection_count.desc()
        ).limit(20).all()
        
        # Summary panel
        console.print(Panel(
            f"[bold]V16 Privacy Risk Report[/bold]\n"
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
            f"Total beacons analyzed: {stats['normalized_beacons']}\n"
            f"[bold red]Privacy leaks detected: {stats['privacy_leaks']}[/bold red]\n"
            f"[bold red]High/Critical risk: {stats['high_risk_leaks']}[/bold red]",
            title="📊 Summary",
            border_style="blue",
        ))
        
        if not leaks:
            console.print("\n✅ No privacy leaks detected.")
            return
        
        # Leaks table
        table = Table(
            title="🔴 Privacy Leaks (Top 20)",
            show_header=True,
            header_style="bold red",
        )
        
        table.add_column("Beacon ID", width=15)
        table.add_column("Coordinates", width=22)
        table.add_column("Risk", width=10)
        table.add_column("Type", width=15)
        table.add_column("Address", width=40)
        table.add_column("Count", width=6)
        
        for leak in leaks:
            risk_style = "red" if leak.risk_level == "high" else "yellow"
            table.add_row(
                leak.beacon_uuid[:13] + "...",
                f"{leak.latitude:.5f}, {leak.longitude:.5f}",
                f"[{risk_style}]{leak.risk_level.upper()}[/{risk_style}]",
                leak.address_type or "unknown",
                (leak.address or "")[:38] + "...",
                str(leak.detection_count),
            )
        
        console.print(table)
        
        # Statistics by risk level
        console.print("\n[bold]Risk Distribution:[/bold]")
        for risk in ["high", "critical", "medium", "low"]:
            count = session.query(PrivacyLeak).filter(
                PrivacyLeak.risk_level == risk
            ).count()
            if count > 0:
                style = "red" if risk in ["high", "critical"] else "yellow" if risk == "medium" else "green"
                console.print(f"  [{style}]{risk.upper()}: {count}[/{style}]")
        
    finally:
        session.close()


# =============================================================================
# CLI
# =============================================================================

async def main():
    parser = argparse.ArgumentParser(description="V16 GeoINT Privacy Analyzer")
    parser.add_argument("--analyze", "-a", action="store_true", help="Analyze beacon locations")
    parser.add_argument("--report", "-r", action="store_true", help="Generate privacy report")
    parser.add_argument("--limit", "-l", type=int, default=100, help="Max beacons to analyze")
    args = parser.parse_args()
    
    # Initialize database
    db_manager.init_database()
    
    if args.analyze:
        analyzer = GeoINTAnalyzer()
        try:
            results = await analyzer.analyze_beacons(limit=args.limit)
            
            # Summary
            residential = sum(1 for r in results if r["is_residential"])
            console.print(f"\n[bold]Analysis Complete:[/bold]")
            console.print(f"  Total analyzed: {len(results)}")
            console.print(f"  [red]Residential (privacy risk): {residential}[/red]")
            
        finally:
            await analyzer.close()
    
    if args.report:
        generate_report()
    
    if not args.analyze and not args.report:
        parser.print_help()


if __name__ == "__main__":
    asyncio.run(main())
