"""
Production Ingestor for V16 Beacon Data.

Uses Playwright to bypass WAF/403 protection by emulating a real browser session.
Intercepts API responses, decrypts the custom XOR payload, and persists data to SQLite.

Features:
- Browser-based ingestion (Playwright) to handle auth/cookies
- Custom Payload Decoder (Base64 -> XOR 'utf-8' -> UTF-8)
- Automatic polling every 60 seconds
- SQLite persistence (Raw + Normalized)
- GeoINT Analysis integration (optional)

Usage:
    python production_ingestor.py --interval 60 --headless
"""

import asyncio
import base64
import json
import logging
import signal
import sys
from datetime import datetime
from threading import Event
from typing import Optional, List, Dict, Any

from playwright.async_api import async_playwright, Page, Response, BrowserContext
from sqlalchemy.orm import Session

from db import db_manager, BeaconNormalized
# Optional: from geoint_analyzer import GeoINTAnalyzer

# =============================================================================
# Configuration
# =============================================================================

TARGET_URL = "https://mapabalizasv16.es/"
API_PATTERN = "api/v16"
DEFAULT_INTERVAL = 60  # seconds

# Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    handlers=[
        logging.FileHandler("ingestor.log"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("ingestor")


# =============================================================================
# Payload Decoder
# =============================================================================

class PayloadDecoder:
    """Decodes the V16 API obfuscated payload."""
    
    @staticmethod
    def decode(encoded_str: str) -> Optional[str]:
        """
        Decodes Base64 -> XOR(key='utf-8') -> UTF-8.
        Based on reverse engineering of app.js Payload() function.
        """
        try:
            # 1. Base64 Decode
            # Append padding just in case
            padding = '=' * (-len(encoded_str) % 4)
            encrypted_bytes = base64.b64decode(encoded_str + padding)
            
            # 2. XOR Decryption
            # Key found in app.js: new TextEncoder().encode("utf-8")
            # "utf-8" in bytes is [117, 116, 102, 45, 56]
            key = b"utf-8"
            
            decrypted_bytes = bytearray(len(encrypted_bytes))
            for i, byte in enumerate(encrypted_bytes):
                decrypted_bytes[i] = byte ^ key[i % len(key)]
            
            # 3. Text Decode
            return decrypted_bytes.decode("utf-8")
            
        except Exception as e:
            logger.error(f"Decoding failed: {e}")
            return None


# =============================================================================
# Browser Ingestor
# =============================================================================

class BrowserIngestor:
    def __init__(self, interval: int = 60, headless: bool = True):
        self.interval = interval
        self.headless = headless
        self.is_running = False
        self.latest_data: Optional[str] = None
        self.data_event = asyncio.Event()
        self.page: Optional[Page] = None
        
    async def _handle_response(self, response: Response):
        """Intercepts network responses."""
        if API_PATTERN in response.url and response.status == 200:
            try:
                # Capture the text body (which is the encoded string)
                text = await response.text()
                if text:
                    self.latest_data = text
                    self.data_event.set()
                    logger.info(f"CAPTURED: API response ({len(text)} bytes)")
            except Exception as e:
                logger.error(f"Failed to read response: {e}")

    async def start(self):
        """Main ingestion loop."""
        logger.info(f"Starting Browser Ingestor (Headless: {self.headless})")
        db_manager.init_database()
        
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=self.headless,
                args=["--disable-blink-features=AutomationControlled"]
            )
            context = await browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                viewport={"width": 1280, "height": 720}
            )
            
            self.page = await context.new_page()
            
            # Attach response listener
            self.page.on("response", self._handle_response)
            
            try:
                logger.info(f"Navigating to {TARGET_URL}...")
                await self.page.goto(TARGET_URL, wait_until="networkidle", timeout=60000)
                logger.info("Page loaded. Generating cookies/tokens...")
                
                # Initial wait to let app.js initialize
                await asyncio.sleep(5)
                
                self.is_running = True
                
                while self.is_running:
                    loop_start = datetime.now()
                    self.data_event.clear()
                    self.latest_data = None
                    
                    logger.info("Triggering data refresh...")
                    
                    # Call the global 'cargar()' function from app.js
                    try:
                        await self.page.evaluate("if (typeof cargar === 'function') { cargar(); } else { console.log('cargar() not found'); }")
                    except Exception as e:
                        logger.error(f"Error triggering cargar(): {e}")
                        # Fallback: Reload page if simple refresh fails
                        await self.page.reload(wait_until="networkidle")
                    
                    # Wait for response capture
                    try:
                        await asyncio.wait_for(self.data_event.wait(), timeout=15.0)
                        
                        if self.latest_data:
                            self._process_data(self.latest_data)
                        else:
                            logger.warning("No data captured this cycle.")
                            
                    except asyncio.TimeoutError:
                        logger.warning("Timeout waiting for API response")
                        
                    # Sleep for reliability
                    elapsed = (datetime.now() - loop_start).total_seconds()
                    sleep_time = max(5, self.interval - elapsed)
                    logger.info(f"Sleeping {sleep_time:.1f}s...")
                    await asyncio.sleep(sleep_time)
                    
            except Exception as e:
                logger.critical(f"Browser crash: {e}", exc_info=True)
            finally:
                await browser.close()
                logger.info("Browser closed.")

    def _process_data(self, encoded_payload: str):
        """Decodes and persists data."""
        # 1. Decode
        decoded_json_str = PayloadDecoder.decode(encoded_payload)
        
        if not decoded_json_str:
            return

        try:
            data = json.loads(decoded_json_str)
        except json.JSONDecodeError:
            logger.error("Decoded payload is not valid JSON")
            return

        beacons = data.get("balizas", [])
        updated_at = data.get("updatedAt", "")
        
        logger.info(f"Decoded {len(beacons)} beacons (Updated: {updated_at})")
        
        # 2. Persist
        session = db_manager.get_session()
        try:
            # Store raw for audit
            db_manager.insert_raw(
                session, 
                raw_response=decoded_json_str, 
                beacon_count=len(beacons)
            )
            
            # Store normalized
            new_count = 0
            for b in beacons:
                # Map JSON fields to DB schema
                # JSON: {id, lat, lon, carretera, sentido, ...}
                uuid = str(b.get("id"))
                lat = float(b.get("lat", 0))
                lon = float(b.get("lon", 0))
                
                # Timestamp parsing
                # Format: "2026-01-06T14:17:18.275Z"
                last_seen_str = b.get("lastSeen") or b.get("firstSeen")
                reported_time = None
                if last_seen_str:
                    try:
                        # Handle 'Z' by replacing with +00:00 for python < 3.11 compatibility if needed,
                        # or just rely on fromisoformat if >= 3.7 (matches Z only if newer)
                        # Safe way:
                        clean_ts = last_seen_str.replace("Z", "+00:00")
                        reported_time = datetime.fromisoformat(clean_ts)
                    except ValueError:
                        pass
                
                # Upsert
                # Note: We filter extra fields to avoid DB errors since schema is strict
                # DB fields: beacon_uuid, latitude, longitude, reported_time, speed, heading...
                # JSON fields like 'carretera' are ignored for now as they aren't in BeaconNormalized schema
                
                _, is_new = db_manager.upsert_beacon(
                    session,
                    beacon_uuid=uuid,
                    latitude=lat,
                    longitude=lon,
                    reported_time=reported_time,
                    # Optional mappings if available in JSON
                    # speed=b.get("speed"), 
                    # heading=b.get("heading")
                )
                if is_new:
                    new_count += 1
            
            session.commit()
            logger.info(f"DB Update: {new_count} new beacons detected.")
            
        except Exception as e:
            session.rollback()
            logger.error(f"DB Error: {e}")
        finally:
            session.close()


# =============================================================================
# Main Entry Point
# =============================================================================

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="V16 Production Ingestor")
    parser.add_argument("--interval", type=int, default=60, help="Poll interval in seconds")
    parser.add_argument("--headless", action="store_true", help="Run browser in headless mode")
    parser.add_argument("--visible", action="store_false", dest="headless", help="Show browser window")
    parser.set_defaults(headless=True)
    args = parser.parse_args()
    
    ingestor = BrowserIngestor(interval=args.interval, headless=args.headless)
    
    # Handle Ctrl+C
    def signal_handler(sig, frame):
        print("\nStopping ingestor...")
        ingestor.is_running = False
        
    signal.signal(signal.SIGINT, signal_handler)
    
    try:
        asyncio.run(ingestor.start())
    except KeyboardInterrupt:
        pass
