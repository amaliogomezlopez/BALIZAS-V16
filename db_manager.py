"""
Database Manager for Dynamic Blackspot Collector.

Provides context-managed database connections with write-optimized
SQLite pragmas and sessionizer logic for tracking incident lifecycles.
"""

import hashlib
import logging
from contextlib import contextmanager
from datetime import datetime
from typing import Generator, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum as SQLEnum,
    Float,
    Index,
    Integer,
    String,
    create_engine,
    event,
    text,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from config import config
from models import IncidentStatus

# Configure logging
logger = logging.getLogger(__name__)

# SQLAlchemy Base
Base = declarative_base()


# =============================================================================
# ORM Models
# =============================================================================

class IncidentORM(Base):
    """
    SQLAlchemy ORM model for incidents table.
    
    Tracks the complete lifecycle of a beacon activation:
    - When it first appeared (start_time)
    - Last time it was seen in API (last_seen_time)
    - When it disappeared (end_time)
    - Computed duration
    """
    __tablename__ = "incidents"
    
    # Primary key: hash of beacon_uuid + start_time
    incident_id = Column(String(64), primary_key=True)
    
    # Beacon identifier from DGT API
    beacon_uuid = Column(String(100), nullable=False, index=True)
    
    # Location
    latitude = Column(Float, nullable=False, index=True)
    longitude = Column(Float, nullable=False, index=True)
    
    # Lifecycle timestamps
    start_time = Column(DateTime, nullable=False, index=True)
    last_seen_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=True)
    
    # Computed duration in minutes
    duration_minutes = Column(Integer, default=0)
    
    # Status: 'active' or 'closed'
    status = Column(
        SQLEnum(IncidentStatus, native_enum=False, length=20),
        default=IncidentStatus.ACTIVE,
        index=True
    )
    
    # Composite indexes for common query patterns
    __table_args__ = (
        Index("ix_incident_location", "latitude", "longitude"),
        Index("ix_incident_status_time", "status", "start_time"),
        Index("ix_incident_beacon_status", "beacon_uuid", "status"),
    )
    
    def __repr__(self) -> str:
        return f"<Incident(id={self.incident_id[:8]}..., beacon={self.beacon_uuid}, status={self.status})>"


# =============================================================================
# Database Manager
# =============================================================================

class DatabaseManager:
    """
    Manages database connections with proper resource handling.
    
    Features:
    - Context manager for safe connection handling
    - Write-optimized SQLite pragmas
    - Sessionizer logic for incident lifecycle tracking
    """
    
    def __init__(self, connection_url: Optional[str] = None):
        """
        Initialize database manager.
        
        Args:
            connection_url: Database connection URL (defaults to config)
        """
        self.connection_url = connection_url or config.database.connection_url
        self._engine = None
        self._session_factory = None
    
    def _create_engine(self):
        """Create SQLAlchemy engine with optimizations."""
        engine = create_engine(
            self.connection_url,
            echo=False,  # Set True for SQL debugging
            pool_pre_ping=True,
        )
        
        # SQLite-specific optimizations
        if "sqlite" in self.connection_url:
            @event.listens_for(engine, "connect")
            def set_sqlite_pragma(dbapi_connection, connection_record):
                cursor = dbapi_connection.cursor()
                # WAL mode for better write concurrency
                cursor.execute("PRAGMA journal_mode=WAL;")
                # Faster writes (less durable, ok for this use case)
                cursor.execute("PRAGMA synchronous=NORMAL;")
                # Increase cache size (64MB)
                cursor.execute("PRAGMA cache_size=-64000;")
                # Enable memory-mapped I/O (256MB)
                cursor.execute("PRAGMA mmap_size=268435456;")
                # Temp storage in memory
                cursor.execute("PRAGMA temp_store=MEMORY;")
                cursor.close()
        
        return engine
    
    @property
    def engine(self):
        """Lazy engine initialization."""
        if self._engine is None:
            self._engine = self._create_engine()
        return self._engine
    
    @property
    def session_factory(self):
        """Lazy session factory initialization."""
        if self._session_factory is None:
            self._session_factory = sessionmaker(bind=self.engine)
        return self._session_factory
    
    def init_database(self) -> None:
        """Create all tables if they don't exist."""
        Base.metadata.create_all(self.engine)
        logger.info("Database initialized successfully")
    
    @contextmanager
    def get_session(self) -> Generator[Session, None, None]:
        """
        Context manager for database sessions.
        
        Usage:
            with db_manager.get_session() as session:
                # do stuff
                session.commit()
        """
        session = self.session_factory()
        try:
            yield session
        except Exception as e:
            session.rollback()
            logger.error(f"Database error, rolled back: {e}")
            raise
        finally:
            session.close()
    
    # =========================================================================
    # Sessionizer Logic
    # =========================================================================
    
    @staticmethod
    def generate_incident_id(beacon_uuid: str, start_time: datetime) -> str:
        """Generate unique incident ID from beacon UUID and start time."""
        raw = f"{beacon_uuid}:{start_time.isoformat()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]
    
    def get_active_incidents(self, session: Session) -> dict[str, IncidentORM]:
        """
        Get all currently active incidents.
        
        Returns:
            Dict mapping beacon_uuid to IncidentORM for active incidents
        """
        active = session.query(IncidentORM).filter(
            IncidentORM.status == IncidentStatus.ACTIVE
        ).all()
        
        return {inc.beacon_uuid: inc for inc in active}
    
    def upsert_incident(
        self,
        session: Session,
        beacon_uuid: str,
        latitude: float,
        longitude: float,
        active_incidents: dict[str, IncidentORM],
        now: Optional[datetime] = None,
    ) -> tuple[IncidentORM, bool]:
        """
        Create new incident or update existing one.
        
        Args:
            session: Database session
            beacon_uuid: DGT beacon identifier
            latitude: Beacon latitude
            longitude: Beacon longitude
            active_incidents: Dict of currently active incidents
            now: Current timestamp (defaults to utcnow)
            
        Returns:
            Tuple of (incident, is_new)
        """
        now = now or datetime.utcnow()
        
        if beacon_uuid in active_incidents:
            # Update existing incident
            incident = active_incidents[beacon_uuid]
            incident.last_seen_time = now
            incident.duration_minutes = int(
                (now - incident.start_time).total_seconds() / 60
            )
            return incident, False
        else:
            # Create new incident
            incident_id = self.generate_incident_id(beacon_uuid, now)
            incident = IncidentORM(
                incident_id=incident_id,
                beacon_uuid=beacon_uuid,
                latitude=latitude,
                longitude=longitude,
                start_time=now,
                last_seen_time=now,
                status=IncidentStatus.ACTIVE,
                duration_minutes=0,
            )
            session.add(incident)
            return incident, True
    
    def close_stale_incidents(
        self,
        session: Session,
        current_beacon_uuids: set[str],
        active_incidents: dict[str, IncidentORM],
        now: Optional[datetime] = None,
    ) -> int:
        """
        Close incidents for beacons no longer in API response.
        
        Args:
            session: Database session
            current_beacon_uuids: Set of beacon UUIDs in current API response
            active_incidents: Dict of currently active incidents
            now: Current timestamp for end_time
            
        Returns:
            Number of incidents closed
        """
        now = now or datetime.utcnow()
        closed_count = 0
        
        for beacon_uuid, incident in active_incidents.items():
            if beacon_uuid not in current_beacon_uuids:
                # Beacon disappeared from API - close the incident
                incident.status = IncidentStatus.CLOSED
                incident.end_time = incident.last_seen_time  # Use last seen, not now
                incident.duration_minutes = int(
                    (incident.end_time - incident.start_time).total_seconds() / 60
                )
                closed_count += 1
                logger.info(
                    f"Closed incident {incident.incident_id[:8]}... "
                    f"(duration: {incident.duration_minutes} min)"
                )
        
        return closed_count
    
    def get_closed_incidents(
        self,
        session: Session,
        min_duration_minutes: int = 0,
    ) -> list[IncidentORM]:
        """
        Get all closed incidents, optionally filtered by duration.
        
        Args:
            session: Database session
            min_duration_minutes: Minimum duration filter
            
        Returns:
            List of closed incidents
        """
        query = session.query(IncidentORM).filter(
            IncidentORM.status == IncidentStatus.CLOSED
        )
        
        if min_duration_minutes > 0:
            query = query.filter(
                IncidentORM.duration_minutes >= min_duration_minutes
            )
        
        return query.order_by(IncidentORM.start_time.desc()).all()
    
    def get_statistics(self, session: Session) -> dict:
        """Get database statistics for monitoring."""
        total = session.query(IncidentORM).count()
        active = session.query(IncidentORM).filter(
            IncidentORM.status == IncidentStatus.ACTIVE
        ).count()
        closed = session.query(IncidentORM).filter(
            IncidentORM.status == IncidentStatus.CLOSED
        ).count()
        
        # Average duration of closed incidents
        avg_result = session.execute(text(
            "SELECT AVG(duration_minutes) FROM incidents WHERE status = 'closed'"
        )).scalar()
        
        return {
            "total_incidents": total,
            "active_incidents": active,
            "closed_incidents": closed,
            "avg_duration_minutes": round(avg_result or 0, 1),
        }


# Global database manager instance
db_manager = DatabaseManager()
