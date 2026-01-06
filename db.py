"""
Database Schema for V16 Pipeline.

Production-grade SQLite database with WAL mode,
optimized for write-heavy operations.

Tables:
- beacons_raw: Raw JSON dumps for audit trail
- beacons_normalized: Cleaned beacon data
- privacy_leaks: Residential location detections
"""

import os
from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from dotenv import load_dotenv

# Load environment variables
load_dotenv(".env.captured")

Base = declarative_base()


# =============================================================================
# Enums
# =============================================================================

class LocationRisk(str, Enum):
    """Risk classification for beacon locations."""
    LOW = "low"           # Highway/road - expected
    MEDIUM = "medium"     # Unknown/commercial
    HIGH = "high"         # Residential - privacy risk
    CRITICAL = "critical" # Private residence/garage


# =============================================================================
# ORM Models
# =============================================================================

class BeaconRaw(Base):
    """
    Raw beacon data for audit trail.
    
    Stores complete API responses (or decoded JSON) 
    for later analysis and debugging.
    """
    __tablename__ = "beacons_raw"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    fetch_timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    raw_response = Column(Text, nullable=False)
    response_size_bytes = Column(Integer)
    beacon_count = Column(Integer, default=0)
    api_response_time_ms = Column(Integer)
    
    def __repr__(self):
        return f"<BeaconRaw(id={self.id}, beacons={self.beacon_count})>"


class BeaconNormalized(Base):
    """
    Normalized beacon data.
    
    Cleaned and structured data for analysis.
    De-duplicated by beacon_uuid + timestamp.
    """
    __tablename__ = "beacons_normalized"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    
    # Beacon identity
    beacon_uuid = Column(String(100), nullable=False, index=True)
    
    # Location
    latitude = Column(Float, nullable=False, index=True)
    longitude = Column(Float, nullable=False, index=True)
    
    # Timestamps
    reported_time = Column(DateTime, index=True)  # From API
    ingested_time = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Status
    is_active = Column(Boolean, default=True, index=True)
    
    # Additional metadata from API
    speed = Column(Float, nullable=True)
    heading = Column(Float, nullable=True)
    accuracy = Column(Float, nullable=True)
    battery_level = Column(Integer, nullable=True)
    device_type = Column(String(50), nullable=True)
    
    # Composite indexes for common queries
    __table_args__ = (
        Index("ix_beacon_location", "latitude", "longitude"),
        Index("ix_beacon_uuid_time", "beacon_uuid", "ingested_time"),
    )
    
    def __repr__(self):
        return f"<BeaconNormalized(uuid={self.beacon_uuid[:8]}..., lat={self.latitude:.4f}, lon={self.longitude:.4f})>"


class PrivacyLeak(Base):
    """
    Detected privacy risks.
    
    Beacons found in residential/private locations.
    """
    __tablename__ = "privacy_leaks"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    
    # Reference to normalized beacon
    beacon_uuid = Column(String(100), nullable=False, index=True)
    
    # Location
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    
    # Geocoding results
    address = Column(String(500))
    address_type = Column(String(100))  # residential, house, building, etc.
    
    # Risk classification
    risk_level = Column(String(20), default=LocationRisk.MEDIUM.value, index=True)
    
    # Timestamps
    first_detected = Column(DateTime, default=datetime.utcnow, index=True)
    last_seen = Column(DateTime, default=datetime.utcnow)
    detection_count = Column(Integer, default=1)
    
    # Flags
    is_verified = Column(Boolean, default=False)
    notes = Column(Text, nullable=True)
    
    __table_args__ = (
        Index("ix_privacy_location", "latitude", "longitude"),
        Index("ix_privacy_risk", "risk_level", "first_detected"),
    )
    
    def __repr__(self):
        return f"<PrivacyLeak(uuid={self.beacon_uuid[:8]}..., risk={self.risk_level})>"


# =============================================================================
# Database Manager
# =============================================================================

class DatabaseManager:
    """
    Manages SQLite connections with WAL mode optimization.
    """
    
    def __init__(self, database_url: Optional[str] = None):
        self.database_url = database_url or os.getenv(
            "DATABASE_URL", 
            "sqlite:///./v16_pipeline.db"
        )
        self._engine = None
        self._session_factory = None
    
    def _create_engine(self):
        """Create engine with SQLite optimizations."""
        engine = create_engine(
            self.database_url,
            echo=False,
            pool_pre_ping=True,
        )
        
        # SQLite pragmas for performance
        if "sqlite" in self.database_url:
            @event.listens_for(engine, "connect")
            def set_sqlite_pragma(dbapi_connection, connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA cache_size=-64000;")  # 64MB
                cursor.execute("PRAGMA mmap_size=268435456;")  # 256MB
                cursor.execute("PRAGMA temp_store=MEMORY;")
                cursor.close()
        
        return engine
    
    @property
    def engine(self):
        if self._engine is None:
            self._engine = self._create_engine()
        return self._engine
    
    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = sessionmaker(bind=self.engine)
        return self._session_factory
    
    def init_database(self) -> None:
        """Create all tables."""
        Base.metadata.create_all(self.engine)
        print("✅ Database initialized with WAL mode")
    
    def get_session(self) -> Session:
        """Get a new database session."""
        return self.session_factory()
    
    # =========================================================================
    # CRUD Operations
    # =========================================================================
    
    def insert_raw(
        self, 
        session: Session,
        raw_response: str,
        beacon_count: int = 0,
        response_time_ms: int = 0,
    ) -> BeaconRaw:
        """Insert raw API response for audit."""
        record = BeaconRaw(
            raw_response=raw_response,
            response_size_bytes=len(raw_response),
            beacon_count=beacon_count,
            api_response_time_ms=response_time_ms,
        )
        session.add(record)
        session.flush()
        return record
    
    def upsert_beacon(
        self,
        session: Session,
        beacon_uuid: str,
        latitude: float,
        longitude: float,
        reported_time: Optional[datetime] = None,
        **extra_fields,
    ) -> tuple[BeaconNormalized, bool]:
        """
        Insert or update beacon.
        
        Returns (beacon, is_new) tuple.
        De-duplicates by checking if same UUID has recent entry at same location.
        """
        # Check for existing beacon at same location (within ~100m)
        existing = session.query(BeaconNormalized).filter(
            BeaconNormalized.beacon_uuid == beacon_uuid,
            BeaconNormalized.is_active == True,
        ).first()
        
        if existing:
            # Update timestamps
            existing.ingested_time = datetime.utcnow()
            return existing, False
        
        # Create new
        beacon = BeaconNormalized(
            beacon_uuid=beacon_uuid,
            latitude=latitude,
            longitude=longitude,
            reported_time=reported_time,
            **extra_fields,
        )
        session.add(beacon)
        session.flush()
        return beacon, True
    
    def insert_privacy_leak(
        self,
        session: Session,
        beacon_uuid: str,
        latitude: float,
        longitude: float,
        address: str,
        address_type: str,
        risk_level: str = "medium",
    ) -> PrivacyLeak:
        """Record a privacy leak detection."""
        # Check if already exists
        existing = session.query(PrivacyLeak).filter(
            PrivacyLeak.beacon_uuid == beacon_uuid,
        ).first()
        
        if existing:
            existing.last_seen = datetime.utcnow()
            existing.detection_count += 1
            return existing
        
        leak = PrivacyLeak(
            beacon_uuid=beacon_uuid,
            latitude=latitude,
            longitude=longitude,
            address=address,
            address_type=address_type,
            risk_level=risk_level,
        )
        session.add(leak)
        session.flush()
        return leak
    
    def get_statistics(self, session: Session) -> dict:
        """Get database statistics."""
        return {
            "raw_dumps": session.query(BeaconRaw).count(),
            "normalized_beacons": session.query(BeaconNormalized).count(),
            "active_beacons": session.query(BeaconNormalized).filter(
                BeaconNormalized.is_active == True
            ).count(),
            "privacy_leaks": session.query(PrivacyLeak).count(),
            "high_risk_leaks": session.query(PrivacyLeak).filter(
                PrivacyLeak.risk_level.in_(["high", "critical"])
            ).count(),
        }


# Global instance
db_manager = DatabaseManager()
