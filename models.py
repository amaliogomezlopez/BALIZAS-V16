"""
Pydantic models for V16 Beacon Privacy Auditor.

This module defines all data validation models for API responses,
internal data structures, and configuration.
"""

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


class LocationType(str, Enum):
    """Classification of beacon location type."""
    ROAD = "road"
    RESIDENTIAL = "residential"
    UNKNOWN = "unknown"


class BeaconAPIItem(BaseModel):
    """
    Single beacon item from DGT API response.
    
    Adapts to the expected DGT 3.0 API structure.
    Field names may need adjustment based on actual API schema.
    """
    model_config = ConfigDict(populate_by_name=True)
    
    id: str = Field(..., description="Unique beacon identifier from API")
    latitude: float = Field(..., alias="lat", ge=-90, le=90)
    longitude: float = Field(..., alias="lon", ge=-180, le=180)
    timestamp: Optional[datetime] = Field(default=None, description="Activation timestamp")
    status: Optional[str] = Field(default="active", description="Beacon status")
    
    # Additional metadata that might be present
    device_type: Optional[str] = Field(default=None, alias="deviceType")
    battery_level: Optional[int] = Field(default=None, alias="batteryLevel")


class BeaconAPIResponse(BaseModel):
    """
    Full API response structure from DGT endpoint.
    
    Structure may need adjustment based on actual API schema.
    """
    model_config = ConfigDict(populate_by_name=True)
    
    success: bool = Field(default=True)
    count: int = Field(default=0, alias="total")
    beacons: list[BeaconAPIItem] = Field(default_factory=list, alias="data")
    timestamp: Optional[datetime] = Field(default=None)


class BeaconData(BaseModel):
    """
    Validated and normalized beacon data for internal processing.
    """
    anonymous_id: str = Field(..., description="Hashed/anonymized beacon ID")
    latitude: float = Field(..., ge=-90, le=90)
    longitude: float = Field(..., ge=-180, le=180)
    original_timestamp: Optional[datetime] = None
    
    @property
    def coordinates(self) -> tuple[float, float]:
        """Return (lat, lon) tuple for geocoding."""
        return (self.latitude, self.longitude)


class GeocodingResult(BaseModel):
    """
    Result from reverse geocoding operation.
    """
    address: str = Field(..., description="Human-readable address")
    location_type: LocationType = Field(default=LocationType.UNKNOWN)
    is_suspicious: bool = Field(default=False)
    raw_type: Optional[str] = Field(default=None, description="Raw OSM type")
    raw_class: Optional[str] = Field(default=None, description="Raw OSM class")
    confidence: Optional[float] = Field(default=None, ge=0, le=1)


class ProcessedBeacon(BaseModel):
    """
    Fully processed beacon with location classification.
    Ready for database insertion.
    """
    anonymous_id: str
    latitude: float
    longitude: float
    location_type: LocationType
    address_guess: str
    is_suspicious: bool
    event_timestamp: datetime = Field(default_factory=datetime.utcnow)
    raw_geocoding_type: Optional[str] = None


class ScanStatistics(BaseModel):
    """
    Statistics for a single scan cycle.
    """
    total_beacons: int = 0
    new_beacons: int = 0
    moved_beacons: int = 0
    suspicious_count: int = 0
    road_count: int = 0
    unknown_count: int = 0
    geocoding_errors: int = 0
    scan_duration_seconds: float = 0.0


class SessionConfig(BaseModel):
    """
    Configuration loaded from environment.
    """
    dgt_api_url: str = "https://api.dgt.es/v1/beacons/active"
    dgt_api_key: Optional[str] = None
    nominatim_user_agent: str = "V16PrivacyAuditor/1.0"
    google_maps_api_key: Optional[str] = None
    database_url: str = "sqlite+aiosqlite:///./v16_beacons.db"
    scan_interval_seconds: int = 60
    max_retries: int = 3
    request_timeout: int = 30


# =============================================================================
# Dynamic Blackspot Collector Models
# =============================================================================

class IncidentStatus(str, Enum):
    """Status of a beacon incident lifecycle."""
    ACTIVE = "active"
    CLOSED = "closed"


class Incident(BaseModel):
    """
    Represents a single beacon incident lifecycle.
    
    Tracks from first appearance (start_time) through
    continuous polling (last_seen_time) to disappearance (end_time).
    """
    model_config = ConfigDict(from_attributes=True)
    
    incident_id: str = Field(..., description="UUID hash of beacon_uuid + start_time")
    beacon_uuid: str = Field(..., description="Original DGT beacon identifier")
    latitude: float = Field(..., ge=-90, le=90)
    longitude: float = Field(..., ge=-180, le=180)
    start_time: datetime = Field(..., description="First seen timestamp")
    last_seen_time: datetime = Field(..., description="Most recent poll timestamp")
    end_time: Optional[datetime] = Field(default=None, description="When beacon disappeared")
    duration_minutes: int = Field(default=0, description="Computed duration")
    status: IncidentStatus = Field(default=IncidentStatus.ACTIVE)
    
    def compute_duration(self) -> int:
        """Calculate duration in minutes from start to end/last_seen."""
        end = self.end_time or self.last_seen_time
        delta = end - self.start_time
        return int(delta.total_seconds() / 60)


class IngestionStats(BaseModel):
    """Statistics for a single ingestion cycle."""
    poll_timestamp: datetime = Field(default_factory=datetime.utcnow)
    beacons_in_api: int = 0
    incidents_updated: int = 0
    incidents_created: int = 0
    incidents_closed: int = 0
    active_incidents: int = 0
    poll_duration_seconds: float = 0.0
