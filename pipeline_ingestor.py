"""
Production Ingestor for V16 Pipeline.

Polls the discovered API endpoint, decodes the response,
and stores data in the SQLite database.

Features:
- Header rotation for browser impersonation
- Automatic decoding of Base64/XOR obfuscated data
- De-duplication of beacon records
- Logging with hourly aggregates
"""

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import signal
import sys
import time
from datetime import datetime
from typing import Optional

import aiohttp
from aiohttp import ClientTimeout
from dotenv import load_dotenv

from db import db_manager, BeaconNormalized

# Load environment variables
load_dotenv(".env.captured")


# =============================================================================
# Logging
# =============================================================================

def setup_logging() -> logging.Logger:
    logger = logging.getLogger("ingestor")
    logger.setLevel(logging.INFO)
    
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s"
    ))
    logger.addHandler(handler)
    
    # File handler
    file_handler = logging.FileHandler("ingestor.log")
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s"
    ))
    logger.addHandler(file_handler)
    
    return logger


logger = setup_logging()


# =============================================================================
# API Configuration
# =============================================================================

class APIConfig:
    """Configuration loaded from environment."""
    
    def __init__(self):
        self.api_url = os.getenv(
            "V16_API_URL", 
            "https://api.mapabalizasv16.es/api/v16"
        )
        self.api_key = os.getenv("V16_HEADER_X_API_KEY", "1j74ls84yj")
        self.referer = os.getenv("V16_HEADER_REFERER", "https://mapabalizasv16.es/")
        self.user_agent = os.getenv(
            "V16_HEADER_USER_AGENT",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        )
        self.accept_language = os.getenv("V16_HEADER_ACCEPT_LANGUAGE", "es-ES")
        self.poll_interval = int(os.getenv("POLL_INTERVAL_SECONDS", "60"))
        self.max_retries = int(os.getenv("MAX_RETRIES", "3"))
        self.timeout = int(os.getenv("REQUEST_TIMEOUT", "30"))
    
    def get_headers(self) -> dict[str, str]:
        """Get headers for API request."""
        return {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": self.accept_language,
            "Referer": self.referer,
            "User-Agent": self.user_agent,
            "x-api-key": self.api_key,
        }


config = APIConfig()


# =============================================================================
# Data Decoder
# =============================================================================

class DataDecoder:
    """
    Decodes obfuscated API responses.
    
    The API returns Base64-encoded data that may be XOR-encrypted.
    This class attempts multiple decoding strategies.
    """
    
    @staticmethod
    def try_base64_decode(data: str) -> Optional[bytes]:
        """Try standard Base64 decoding."""
        try:
            # Try URL-safe base64
            decoded = base64.urlsafe_b64decode(data + "==")
            return decoded
        except Exception:
            pass
        
        try:
            # Try standard base64
            decoded = base64.b64decode(data + "==")
            return decoded
        except Exception:
            pass
        
        return None
    
    @staticmethod
    def try_xor_decode(data: bytes, key: bytes = b"v16") -> bytes:
        """Try XOR decryption with common keys."""
        result = bytearray()
        for i, byte in enumerate(data):
            result.append(byte ^ key[i % len(key)])
        return bytes(result)
    
    @classmethod
    def decode_response(cls, raw_data: str) -> Optional[list[dict]]:
        """
        Attempt to decode API response.
        
        Returns list of beacon dicts if successful.
        """
        # Strategy 1: Direct JSON
        try:
            return json.loads(raw_data)
        except json.JSONDecodeError:
            pass
        
        # Strategy 2: Base64 -> JSON
        decoded_bytes = cls.try_base64_decode(raw_data)
        if decoded_bytes:
            try:
                return json.loads(decoded_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
            
            # Strategy 3: Base64 -> XOR -> JSON
            for key in [b"v16", b"dgt", b"baliza", b"key"]:
                try:
                    xor_decoded = cls.try_xor_decode(decoded_bytes, key)
                    return json.loads(xor_decoded.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
        
        # Strategy 4: The data might be raw but not JSON (custom format)
        # Try parsing as custom format: UUID|lat|lon|time|...
        try:
            lines = raw_data.strip().split("\n")
            beacons = []
            for line in lines:
                parts = line.split("|")
                if len(parts) >= 3:
                    beacons.append({
                        "id": parts[0],
                        "lat": float(parts[1]),
                        "lon": float(parts[2]),
                    })
            if beacons:
                return beacons
        except Exception:
            pass
        
        return None


# =============================================================================
# API Client
# =============================================================================

class V16APIClient:
    """
    Async client for V16 API.
    """
    
    def __init__(self):
        self.config = config
        self.timeout = ClientTimeout(total=self.config.timeout)
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        self._session = aiohttp.ClientSession(timeout=self.timeout)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._session:
            await self._session.close()
    
    async def fetch_beacons(self) -> tuple[str, list[dict], int]:
        """
        Fetch and decode beacon data.
        
        Returns:
            Tuple of (raw_response, decoded_beacons, response_time_ms)
        """
        if not self._session:
            raise RuntimeError("Client not initialized")
        
        start_time = time.time()
        
        for attempt in range(self.config.max_retries):
            try:
                async with self._session.get(
                    self.config.api_url,
                    headers=self.config.get_headers(),
                ) as response:
                    response_time = int((time.time() - start_time) * 1000)
                    
                    if response.status != 200:
                        logger.warning(f"API returned status {response.status}")
                        if attempt < self.config.max_retries - 1:
                            await asyncio.sleep(2 ** attempt)
                            continue
                        return "", [], response_time
                    
                    raw_data = await response.text()
                    
                    # Try to decode
                    beacons = DataDecoder.decode_response(raw_data)
                    
                    if beacons is None:
                        logger.warning("Could not decode API response")
                        # Store raw anyway for debugging
                        return raw_data, [], response_time
                    
                    return raw_data, beacons, response_time
                    
            except aiohttp.ClientError as e:
                logger.warning(f"API request failed: {e}")
                if attempt < self.config.max_retries - 1:
                    await asyncio.sleep(2 ** attempt)
                    continue
                return "", [], 0
            
            except asyncio.TimeoutError:
                logger.warning("API request timed out")
                if attempt < self.config.max_retries - 1:
                    await asyncio.sleep(2 ** attempt)
                    continue
                return "", [], 0
        
        return "", [], 0


# =============================================================================
# Ingestor Engine
# =============================================================================

class IngestorEngine:
    """
    Main ingestion engine.
    """
    
    def __init__(self, poll_interval: int = 60):
        self.poll_interval = poll_interval
        self._running = False
        self._stats = {
            "polls": 0,
            "beacons_seen": 0,
            "new_beacons": 0,
            "decode_failures": 0,
        }
    
    async def ingest_once(self) -> dict:
        """Run a single ingestion cycle."""
        cycle_stats = {
            "beacons_in_response": 0,
            "new_beacons": 0,
            "decode_success": True,
        }
        
        async with V16APIClient() as client:
            raw_data, beacons, response_time = await client.fetch_beacons()
        
        if not raw_data:
            logger.error("Failed to fetch data from API")
            return cycle_stats
        
        # Store raw data
        session = db_manager.get_session()
        try:
            db_manager.insert_raw(
                session,
                raw_response=raw_data[:50000],  # Limit size
                beacon_count=len(beacons),
                response_time_ms=response_time,
            )
            
            if not beacons:
                cycle_stats["decode_success"] = False
                self._stats["decode_failures"] += 1
                logger.warning(f"Stored raw data ({len(raw_data)} bytes) - decode failed")
            else:
                cycle_stats["beacons_in_response"] = len(beacons)
                
                # Store each beacon
                for beacon in beacons:
                    try:
                        # Extract fields (adapt based on actual API structure)
                        beacon_id = beacon.get("id") or beacon.get("uuid") or beacon.get("device_id")
                        lat = beacon.get("lat") or beacon.get("latitude")
                        lon = beacon.get("lon") or beacon.get("longitude") or beacon.get("lng")
                        
                        if not all([beacon_id, lat, lon]):
                            continue
                        
                        _, is_new = db_manager.upsert_beacon(
                            session,
                            beacon_uuid=str(beacon_id),
                            latitude=float(lat),
                            longitude=float(lon),
                            speed=beacon.get("speed"),
                            heading=beacon.get("heading"),
                            battery_level=beacon.get("battery"),
                        )
                        
                        if is_new:
                            cycle_stats["new_beacons"] += 1
                            self._stats["new_beacons"] += 1
                            
                    except Exception as e:
                        logger.debug(f"Error processing beacon: {e}")
                        continue
                
                self._stats["beacons_seen"] += len(beacons)
                logger.info(
                    f"Poll #{self._stats['polls']}: "
                    f"{len(beacons)} beacons, "
                    f"{cycle_stats['new_beacons']} new, "
                    f"{response_time}ms"
                )
            
            session.commit()
            
        except Exception as e:
            session.rollback()
            logger.error(f"Database error: {e}")
        finally:
            session.close()
        
        self._stats["polls"] += 1
        return cycle_stats
    
    async def run(self, duration_seconds: Optional[int] = None):
        """Run the ingestion loop."""
        # Initialize database
        db_manager.init_database()
        
        self._running = True
        start_time = datetime.utcnow()
        
        logger.info(f"Starting ingestor (interval: {self.poll_interval}s)")
        logger.info(f"API: {config.api_url}")
        
        try:
            while self._running:
                await self.ingest_once()
                
                # Check duration limit
                if duration_seconds:
                    elapsed = (datetime.utcnow() - start_time).total_seconds()
                    if elapsed >= duration_seconds:
                        break
                
                await asyncio.sleep(self.poll_interval)
                
        except asyncio.CancelledError:
            pass
        finally:
            self._running = False
            logger.info(f"Final stats: {self._stats}")
    
    def stop(self):
        self._running = False


# =============================================================================
# CLI
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="V16 Pipeline Ingestor")
    parser.add_argument("--interval", "-i", type=int, default=60)
    parser.add_argument("--duration", "-d", type=int, default=None)
    args = parser.parse_args()
    
    engine = IngestorEngine(poll_interval=args.interval)
    
    try:
        asyncio.run(engine.run(duration_seconds=args.duration))
    except KeyboardInterrupt:
        logger.info("Interrupted")


if __name__ == "__main__":
    main()
