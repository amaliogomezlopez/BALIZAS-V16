"""
V16 Map API Sniffer - Network Reconnaissance Tool

Automates the discovery of hidden API endpoints from https://mapabalizasv16.es/
using Playwright to intercept XHR/Fetch requests.

Usage:
    pip install playwright
    playwright install chromium
    python sniffer.py
"""

import asyncio
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Optional

from playwright.async_api import async_playwright, Response, Request


# Keywords that indicate beacon/geospatial data
API_KEYWORDS = [
    "lat", "lon", "lng", "latitude", "longitude",
    "coordinates", "features", "geometry", "incidents",
    "beacons", "markers", "points", "geojson",
]

# Content types that might contain JSON data
JSON_CONTENT_TYPES = [
    "application/json",
    "application/geo+json",
    "text/json",
]


class APISniffer:
    """
    Intercepts and analyzes network traffic to discover API endpoints.
    """
    
    def __init__(self, target_url: str = "https://mapabalizasv16.es/"):
        self.target_url = target_url
        self.discovered_endpoints: list[dict] = []
        self.captured_headers: dict[str, str] = {}
        
    def _is_json_response(self, content_type: Optional[str]) -> bool:
        """Check if response content type indicates JSON."""
        if not content_type:
            return False
        return any(ct in content_type.lower() for ct in JSON_CONTENT_TYPES)
    
    def _contains_geo_keywords(self, text: str) -> bool:
        """Check if text contains geospatial keywords."""
        text_lower = text.lower()
        return any(keyword in text_lower for keyword in API_KEYWORDS)
    
    def _extract_relevant_headers(self, request: Request) -> dict[str, str]:
        """Extract headers that might be needed for API replication."""
        headers = dict(request.headers)
        relevant_keys = [
            "user-agent", "accept", "accept-language", 
            "authorization", "cookie", "referer", "origin",
            "x-api-key", "x-requested-with", "x-csrf-token",
        ]
        return {k: v for k, v in headers.items() if k.lower() in relevant_keys}
    
    async def _handle_response(self, response: Response) -> None:
        """
        Handle intercepted responses.
        
        Filters for JSON responses containing geospatial data.
        """
        try:
            url = response.url
            status = response.status
            content_type = response.headers.get("content-type", "")
            
            # Skip non-JSON responses
            if not self._is_json_response(content_type):
                return
            
            # Skip small responses (likely not data payloads)
            try:
                body = await response.text()
            except Exception:
                return
            
            if len(body) < 50:
                return
            
            # Check for geospatial keywords
            if not self._contains_geo_keywords(body):
                return
            
            # Parse JSON to verify it's valid
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                return
            
            # Get request headers
            request = response.request
            headers = self._extract_relevant_headers(request)
            
            # Calculate data statistics
            if isinstance(data, list):
                record_count = len(data)
                sample = data[:2] if data else []
            elif isinstance(data, dict):
                # Check common wrapper patterns
                for key in ["data", "features", "results", "items", "beacons"]:
                    if key in data and isinstance(data[key], list):
                        record_count = len(data[key])
                        sample = data[key][:2] if data[key] else []
                        break
                else:
                    record_count = 1
                    sample = data
            else:
                record_count = 1
                sample = data
            
            endpoint_info = {
                "url": url,
                "method": request.method,
                "status": status,
                "content_type": content_type,
                "body_size": len(body),
                "record_count": record_count,
                "headers": headers,
                "sample": sample,
                "timestamp": datetime.now().isoformat(),
            }
            
            self.discovered_endpoints.append(endpoint_info)
            self.captured_headers.update(headers)
            
            # Print discovery
            print(f"\n{'='*60}")
            print(f"🎯 API ENDPOINT DISCOVERED!")
            print(f"{'='*60}")
            print(f"URL: {url}")
            print(f"Method: {request.method}")
            print(f"Status: {status}")
            print(f"Records: {record_count}")
            print(f"Size: {len(body):,} bytes")
            print(f"\n📋 Headers:")
            for k, v in headers.items():
                # Truncate long values
                display_v = v[:80] + "..." if len(v) > 80 else v
                print(f"  {k}: {display_v}")
            print(f"\n📦 Sample Data:")
            print(json.dumps(sample, indent=2, ensure_ascii=False)[:500])
            print(f"{'='*60}\n")
            
        except Exception as e:
            # Silently ignore errors during interception
            pass
    
    async def sniff(self, timeout_seconds: int = 30) -> list[dict]:
        """
        Run the sniffer against target URL.
        
        Args:
            timeout_seconds: How long to wait for API calls
            
        Returns:
            List of discovered endpoint information
        """
        print(f"🔍 Starting API Sniffer...")
        print(f"🎯 Target: {self.target_url}")
        print(f"⏱️  Timeout: {timeout_seconds}s")
        print(f"🔑 Looking for keywords: {', '.join(API_KEYWORDS[:5])}...")
        print()
        
        async with async_playwright() as p:
            # Launch browser
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-infobars",
                ]
            )
            
            # Create context with realistic settings
            context = await browser.new_context(
                viewport={"width": 1920, "height": 1080},
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
                locale="es-ES",
                timezone_id="Europe/Madrid",
            )
            
            page = await context.new_page()
            
            # Attach response handler
            page.on("response", self._handle_response)
            
            try:
                # Navigate to target
                print("🌐 Loading page...")
                await page.goto(
                    self.target_url,
                    wait_until="networkidle",
                    timeout=timeout_seconds * 1000,
                )
                
                # Wait a bit more for lazy-loaded data
                print("⏳ Waiting for async data loads...")
                await page.wait_for_timeout(5000)
                
                # Try scrolling/interacting to trigger more API calls
                await page.mouse.move(500, 500)
                await page.mouse.wheel(0, 300)
                await page.wait_for_timeout(2000)
                
            except Exception as e:
                print(f"⚠️ Navigation error (may still have captured data): {e}")
            
            finally:
                await browser.close()
        
        return self.discovered_endpoints
    
    def save_to_env(self, filepath: str = ".env.captured") -> bool:
        """
        Save discovered API credentials to .env file.
        
        Returns:
            True if successful
        """
        if not self.discovered_endpoints:
            print("❌ No endpoints discovered to save")
            return False
        
        # Use the endpoint with most records (likely the main data)
        best_endpoint = max(
            self.discovered_endpoints,
            key=lambda x: x.get("record_count", 0)
        )
        
        env_content = f"""# V16 API Configuration - Auto-captured by sniffer.py
# Generated: {datetime.now().isoformat()}

# Discovered API Endpoint
V16_API_URL={best_endpoint['url']}
V16_API_METHOD={best_endpoint['method']}

# Captured Headers (for browser impersonation)
"""
        
        for key, value in best_endpoint.get("headers", {}).items():
            env_key = f"V16_HEADER_{key.upper().replace('-', '_')}"
            # Escape special characters
            escaped_value = value.replace('"', '\\"')
            env_content += f'{env_key}="{escaped_value}"\n'
        
        # Write to file
        Path(filepath).write_text(env_content, encoding="utf-8")
        print(f"\n✅ Credentials saved to: {filepath}")
        return True
    
    def save_full_report(self, filepath: str = "api_discovery_report.json") -> None:
        """Save complete discovery report as JSON."""
        report = {
            "target_url": self.target_url,
            "scan_time": datetime.now().isoformat(),
            "endpoints_found": len(self.discovered_endpoints),
            "endpoints": self.discovered_endpoints,
        }
        
        Path(filepath).write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        print(f"📄 Full report saved to: {filepath}")


async def main():
    """Main entry point."""
    print("""
╔══════════════════════════════════════════════════════════╗
║       V16 MAP API SNIFFER - Network Reconnaissance       ║
║                                                          ║
║  This tool intercepts XHR/Fetch requests to discover     ║
║  hidden API endpoints from Single Page Applications.     ║
╚══════════════════════════════════════════════════════════╝
""")
    
    sniffer = APISniffer("https://mapabalizasv16.es/")
    
    # Run the sniffer
    endpoints = await sniffer.sniff(timeout_seconds=45)
    
    # Report results
    print(f"\n{'='*60}")
    print(f"📊 SCAN COMPLETE")
    print(f"{'='*60}")
    print(f"Endpoints discovered: {len(endpoints)}")
    
    if endpoints:
        # Save credentials
        sniffer.save_to_env(".env.captured")
        sniffer.save_full_report("api_discovery_report.json")
        
        print("\n🎉 SUCCESS! API endpoint captured.")
        print("   Next step: Run the ingestor with captured credentials.")
    else:
        print("\n⚠️ No API endpoints found.")
        print("   The site may use WebSockets, SSR, or embedded data.")
        print("   Try running with --visible flag to debug.")


if __name__ == "__main__":
    asyncio.run(main())
