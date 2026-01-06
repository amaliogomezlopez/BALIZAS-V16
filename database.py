"""
SQLAlchemy database schema for V16 Beacon Privacy Auditor.

This module defines the database models, engine configuration,
and async session management. Designed for SQLite with future
PostgreSQL migration in mind.
"""

import os
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum as SQLEnum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    event,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from models import LocationType


# =============================================================================
# Base Configuration
# =============================================================================

class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


# =============================================================================
# Database Models
# =============================================================================

class MonitoringSession(Base):
    """
    Tracks each script execution session.
    
    Useful for auditing when the scanner was running and
    how many beacons were detected per session.
    """
    __tablename__ = "monitoring_sessions"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    start_time: Mapped[datetime] = mapped_column(
        DateTime, 
        default=datetime.utcnow,
        index=True
    )
    end_time: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    total_beacons_found: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_beacons_found: Mapped[int] = mapped_column(Integer, default=0)
    total_events_recorded: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    # Relationships
    events: Mapped[list["Event"]] = relationship(
        "Event", 
        back_populates="session",
        cascade="all, delete-orphan"
    )
    
    def __repr__(self) -> str:
        return f"<MonitoringSession(id={self.id}, start={self.start_time})>"


class Beacon(Base):
    """
    Stores unique beacon identities.
    
    Uses an anonymous_id (hashed from original ID) to maintain
    privacy while still tracking unique devices.
    """
    __tablename__ = "beacons"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    anonymous_id: Mapped[str] = mapped_column(
        String(64), 
        unique=True, 
        nullable=False,
        index=True
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, 
        default=datetime.utcnow,
        index=True
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, 
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )
    total_events: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_events: Mapped[int] = mapped_column(Integer, default=0)
    
    # Relationships
    events: Mapped[list["Event"]] = relationship(
        "Event", 
        back_populates="beacon",
        cascade="all, delete-orphan"
    )
    
    # Composite index for common queries
    __table_args__ = (
        Index("ix_beacon_tracking", "anonymous_id", "last_seen"),
    )
    
    def __repr__(self) -> str:
        return f"<Beacon(id={self.id}, anon_id={self.anonymous_id[:8]}...)>"


class Event(Base):
    """
    Core timeseries data for beacon location events.
    
    Each row represents a beacon being detected at a specific
    location and time, with classification metadata.
    """
    __tablename__ = "events"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    
    # Foreign Keys
    beacon_id: Mapped[int] = mapped_column(
        Integer, 
        ForeignKey("beacons.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    session_id: Mapped[Optional[int]] = mapped_column(
        Integer, 
        ForeignKey("monitoring_sessions.id", ondelete="SET NULL"),
        nullable=True,
        index=True
    )
    
    # Location data (heavily indexed for spatial queries)
    latitude: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    longitude: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    
    # Classification
    location_type: Mapped[str] = mapped_column(
        SQLEnum(LocationType, native_enum=False, length=20),
        default=LocationType.UNKNOWN,
        index=True
    )
    address_guess: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    raw_osm_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    
    # Timestamps
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, 
        default=datetime.utcnow,
        index=True
    )
    api_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    
    # Suspicious flag (critical for privacy analysis)
    is_suspicious: Mapped[bool] = mapped_column(
        Boolean, 
        default=False,
        index=True
    )
    
    # Relationships
    beacon: Mapped["Beacon"] = relationship("Beacon", back_populates="events")
    session: Mapped[Optional["MonitoringSession"]] = relationship(
        "MonitoringSession", 
        back_populates="events"
    )
    
    # Composite indexes for common query patterns
    __table_args__ = (
        Index("ix_event_location", "latitude", "longitude"),
        Index("ix_event_suspicious_time", "is_suspicious", "timestamp"),
        Index("ix_event_beacon_time", "beacon_id", "timestamp"),
    )
    
    def __repr__(self) -> str:
        status = "🔴 SUSPICIOUS" if self.is_suspicious else "✅ OK"
        return f"<Event(id={self.id}, {status}, loc=({self.latitude:.4f}, {self.longitude:.4f}))>"


# =============================================================================
# Database Engine & Session Management
# =============================================================================

def get_database_url() -> str:
    """Get database URL from environment or use default."""
    return os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./v16_beacons.db")


def create_engine_with_pragmas(database_url: str):
    """
    Create async engine with SQLite optimizations.
    
    Enables WAL mode for better concurrency and sets
    other performance pragmas.
    """
    engine = create_async_engine(
        database_url,
        echo=False,  # Set to True for SQL debugging
        pool_pre_ping=True,
    )
    
    @event.listens_for(engine.sync_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        """Set SQLite pragmas on each connection."""
        cursor = dbapi_connection.cursor()
        # Enable WAL mode for better concurrency
        cursor.execute("PRAGMA journal_mode=WAL;")
        # Faster writes (less durable, but fine for this use case)
        cursor.execute("PRAGMA synchronous=NORMAL;")
        # Increase cache size (negative = KB, positive = pages)
        cursor.execute("PRAGMA cache_size=-64000;")  # 64MB cache
        # Enable foreign key constraints
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()
    
    return engine


# Create the async engine
engine = create_engine_with_pragmas(get_database_url())

# Session factory
AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def init_database() -> None:
    """
    Initialize the database by creating all tables.
    
    Call this once at application startup.
    """
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_session() -> AsyncSession:
    """
    Get an async database session.
    
    Usage:
        async with get_session() as session:
            # do stuff
    """
    async with AsyncSessionLocal() as session:
        yield session


# =============================================================================
# Utility Functions
# =============================================================================

async def get_or_create_beacon(
    session: AsyncSession, 
    anonymous_id: str
) -> tuple[Beacon, bool]:
    """
    Get existing beacon or create new one.
    
    Returns:
        Tuple of (beacon, created) where created is True if new.
    """
    from sqlalchemy import select
    
    result = await session.execute(
        select(Beacon).where(Beacon.anonymous_id == anonymous_id)
    )
    beacon = result.scalar_one_or_none()
    
    if beacon:
        return beacon, False
    
    beacon = Beacon(anonymous_id=anonymous_id)
    session.add(beacon)
    await session.flush()
    return beacon, True


async def create_monitoring_session(session: AsyncSession) -> MonitoringSession:
    """Create a new monitoring session."""
    monitoring_session = MonitoringSession()
    session.add(monitoring_session)
    await session.flush()
    return monitoring_session


async def record_event(
    session: AsyncSession,
    beacon: Beacon,
    monitoring_session: MonitoringSession,
    latitude: float,
    longitude: float,
    location_type: LocationType,
    address_guess: str,
    is_suspicious: bool,
    raw_osm_type: Optional[str] = None,
    api_timestamp: Optional[datetime] = None,
) -> Event:
    """
    Record a new beacon event.
    
    Also updates beacon statistics.
    """
    event_obj = Event(
        beacon_id=beacon.id,
        session_id=monitoring_session.id,
        latitude=latitude,
        longitude=longitude,
        location_type=location_type,
        address_guess=address_guess,
        is_suspicious=is_suspicious,
        raw_osm_type=raw_osm_type,
        api_timestamp=api_timestamp,
    )
    session.add(event_obj)
    
    # Update beacon stats
    beacon.total_events += 1
    if is_suspicious:
        beacon.suspicious_events += 1
    beacon.last_seen = datetime.utcnow()
    
    # Update session stats
    monitoring_session.total_events_recorded += 1
    if is_suspicious:
        monitoring_session.suspicious_beacons_found += 1
    
    await session.flush()
    return event_obj
