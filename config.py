"""
Configuration module for Dynamic Blackspot Collector.

Database-agnostic settings that allow swapping between SQLite and PostgreSQL
without changing application logic.
"""

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# Load environment variables
load_dotenv()


class DatabaseType(str, Enum):
    """Supported database backends."""
    SQLITE = "sqlite"
    POSTGRESQL = "postgresql"


@dataclass
class DatabaseConfig:
    """Database connection configuration."""
    
    # Database type (sqlite or postgresql)
    db_type: DatabaseType = DatabaseType.SQLITE
    
    # SQLite settings
    sqlite_path: Path = Path("./blackspots.db")
    
    # PostgreSQL settings (for future migration)
    pg_host: str = "localhost"
    pg_port: int = 5432
    pg_database: str = "blackspots"
    pg_user: str = "postgres"
    pg_password: str = ""
    
    @property
    def connection_url(self) -> str:
        """Generate SQLAlchemy connection URL."""
        if self.db_type == DatabaseType.SQLITE:
            return f"sqlite:///{self.sqlite_path.absolute()}"
        else:
            return (
                f"postgresql://{self.pg_user}:{self.pg_password}"
                f"@{self.pg_host}:{self.pg_port}/{self.pg_database}"
            )
    
    @property
    def async_connection_url(self) -> str:
        """Generate async SQLAlchemy connection URL."""
        if self.db_type == DatabaseType.SQLITE:
            return f"sqlite+aiosqlite:///{self.sqlite_path.absolute()}"
        else:
            return (
                f"postgresql+asyncpg://{self.pg_user}:{self.pg_password}"
                f"@{self.pg_host}:{self.pg_port}/{self.pg_database}"
            )


@dataclass
class APIConfig:
    """DGT API configuration."""
    
    # API endpoint
    base_url: str = "https://api.dgt.es/v1/beacons/active"
    api_key: Optional[str] = None
    
    # Request settings
    timeout_seconds: int = 30
    max_retries: int = 3
    
    # User agent for requests
    user_agent: str = "BlackspotCollector/1.0"


@dataclass
class IngestionConfig:
    """Ingestion engine settings."""
    
    # Polling interval in seconds
    poll_interval_seconds: int = 60
    
    # Consider a beacon "stale" if not seen for this many seconds
    # (used to handle API inconsistencies)
    stale_threshold_seconds: int = 180
    
    # Minimum duration to consider an incident valid (filters accidental triggers)
    min_valid_duration_minutes: int = 5


@dataclass
class LoggingConfig:
    """Logging configuration."""
    
    # Log file path
    log_file: Path = Path("./blackspot_collector.log")
    
    # Log level (DEBUG, INFO, WARNING, ERROR)
    log_level: str = "INFO"
    
    # Log format
    log_format: str = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    
    # Also log to console
    console_logging: bool = True


@dataclass
class VisualizationConfig:
    """Heatmap visualization settings."""
    
    # Output HTML file
    output_file: Path = Path("./index.html")
    
    # Map center (Spain)
    center_latitude: float = 40.4168  # Madrid
    center_longitude: float = -3.7038
    
    # Default zoom level
    default_zoom: int = 6
    
    # Filter: minimum duration to include in heatmap
    min_duration_minutes: int = 15


class Config:
    """
    Main configuration class.
    
    Loads settings from environment variables with sensible defaults.
    """
    
    def __init__(self):
        self.database = DatabaseConfig(
            db_type=DatabaseType(os.getenv("DB_TYPE", "sqlite")),
            sqlite_path=Path(os.getenv("SQLITE_PATH", "./blackspots.db")),
            pg_host=os.getenv("PG_HOST", "localhost"),
            pg_port=int(os.getenv("PG_PORT", "5432")),
            pg_database=os.getenv("PG_DATABASE", "blackspots"),
            pg_user=os.getenv("PG_USER", "postgres"),
            pg_password=os.getenv("PG_PASSWORD", ""),
        )
        
        self.api = APIConfig(
            base_url=os.getenv("DGT_API_URL", "https://api.dgt.es/v1/beacons/active"),
            api_key=os.getenv("DGT_API_KEY"),
            timeout_seconds=int(os.getenv("API_TIMEOUT", "30")),
            max_retries=int(os.getenv("API_MAX_RETRIES", "3")),
        )
        
        self.ingestion = IngestionConfig(
            poll_interval_seconds=int(os.getenv("POLL_INTERVAL", "60")),
            stale_threshold_seconds=int(os.getenv("STALE_THRESHOLD", "180")),
            min_valid_duration_minutes=int(os.getenv("MIN_VALID_DURATION", "5")),
        )
        
        self.logging = LoggingConfig(
            log_file=Path(os.getenv("LOG_FILE", "./blackspot_collector.log")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            console_logging=os.getenv("CONSOLE_LOGGING", "true").lower() == "true",
        )
        
        self.visualization = VisualizationConfig(
            output_file=Path(os.getenv("HEATMAP_OUTPUT", "./index.html")),
            min_duration_minutes=int(os.getenv("MIN_HEATMAP_DURATION", "15")),
        )


# Global configuration instance
config = Config()
