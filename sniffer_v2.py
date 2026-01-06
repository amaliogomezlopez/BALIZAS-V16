"""
V16 Map API Sniffer v2 - Enhanced Network Reconnaissance

Improvements over v1:
- Visible browser mode (headless=False) for debugging
- Longer wait times for lazy-loaded map data
- Logs ALL XHR responses > 1KB (not just keyword matches)
- Filters out known false positives (Google, Facebook, analytics)
- Mouse interaction to trigger lazy loading

Usage:
    python sniffer_v2.py
    python sniffer_v2.py --headless  # Run without browser window
"""

import argparse
import asyncio
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from playwright.async_api import async_playwright, Response, Request


# =============================================================================
# Configuration
# =============================================================================

TARGET_URL = "https://mapabalizasv16.es/"

# Domains to EXCLUDE (false positives)
EXCLUDED_DOMAINS = {
    "google.com", "google.es", "googleads.g.doubleclick.net",
    "googlesyndication.com", "googletagmanager.com", "google-analytics.com",
    "gstatic.com", "googleapis.com", "adtrafficquality.google",
    "facebook.com", "facebook.net", "fbcdn.net",
    "doubleclick.net", "adsserver.com",
    "analytics", "tracking", "beacon",
    "cdn.jsdelivr.net", "cdnjs.cloudflare.com",  # CDNs for libraries
}

# Keywords that indicate beacon/geospatial data (for priority scoring)
GEO_KEYWORDS = [
    "lat", "lon", "lng", "latitude", "longitude",
    "coordinates", "features", "geometry", "geojson",
    "point", "marker", "beacon", "incident", "baliza",
    "position", "location", "track",
]

# Minimum response size to consider (bytes)
MIN_RESPONSE_SIZE = 500


class EnhancedAPISniffer:
    """
    Enhanced network traffic sniffer with broader detection.
    """
    
    def __init__(self, target_url: str = TARGET_URL, headless: bool = False):
        self.target_url = target_url
        self.headless = headless
        self.all_responses: list[dict] = []
        self.priority_responses: list[dict] = []
        
    def _is_excluded_domain(self, url: str) -> bool:
        """Check if URL belongs to an excluded domain."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            for excluded in EXCLUDED_DOMAINS:
                if excluded in domain:
                    return True
            return False
        except Exception:
            return False
    
    def _score_response(self, url: str, body: str) -> int:
        """
        Score a response based on how likely it contains geo data.
        Higher score = more likely to be the beacon API.
        """
        score = 0
        url_lower = url.lower()
        body_lower = body.lower()
        
        # URL scoring
        for keyword in GEO_KEYWORDS:
            if keyword in url_lower:
                score += 3
        
        # Body scoring
        for keyword in GEO_KEYWORDS:
            if keyword in body_lower:
                score += 1
        
        # Bonus for array responses (likely list of items)
        if body.strip().startswith('['):
            score += 2
        
        # Bonus for GeoJSON structure
        if '"type"' in body and '"features"' in body:
            score += 5
        
        # Bonus for coordinates pattern
        if re.search(r'-?\d+\.\d+.*-?\d+\.\d+', body):
            score += 2
            
        return score
    
    async def _handle_response(self, response: Response) -> None:
        """Handle intercepted responses - log everything significant."""
        try:
            url = response.url
            status = response.status
            content_type = response.headers.get("content-type", "")
            
            # Skip excluded domains
            if self._is_excluded_domain(url):
                return
            
            # Skip non-successful responses
            if status < 200 or status >= 300:
                return
            
            # Get response body
            try:
                body = await response.text()
            except Exception:
                return
            
            # Skip small responses
            if len(body) < MIN_RESPONSE_SIZE:
                return
            
            # Try to parse as JSON
            is_json = False
            parsed_data = None
            try:
                parsed_data = json.loads(body)
                is_json = True
            except json.JSONDecodeError:
                pass
            
            # Calculate score
            score = self._score_response(url, body)
            
            # Extract headers
            request = response.request
            headers = dict(request.headers)
            relevant_headers = {
                k: v for k, v in headers.items()
                if k.lower() in [
                    "user-agent", "accept", "accept-language",
                    "authorization", "cookie", "referer", "origin",
                    "x-api-key", "x-requested-with"
                ]
            }
            
            # Determine record count
            record_count = 0
            sample = None
            if is_json and parsed_data:
                if isinstance(parsed_data, list):
                    record_count = len(parsed_data)
                    sample = parsed_data[:2] if parsed_data else []
                elif isinstance(parsed_data, dict):
                    for key in ["data", "features", "results", "items", "beacons", "list"]:
                        if key in parsed_data and isinstance(parsed_data[key], list):
                            record_count = len(parsed_data[key])
                            sample = parsed_data[key][:2] if parsed_data[key] else []
                            break
            
            response_info = {
                "url": url,
                "method": request.method,
                "status": status,
                "content_type": content_type,
                "is_json": is_json,
                "body_size": len(body),
                "record_count": record_count,
                "score": score,
                "headers": relevant_headers,
                "sample": sample,
                "body_preview": body[:300] if not is_json else None,
                "timestamp": datetime.now().isoformat(),
            }
            
            self.all_responses.append(response_info)
            
            # Print discovery
            emoji = "🎯" if score >= 5 else "📦" if is_json else "📄"
            json_badge = "[JSON]" if is_json else "[HTML/OTHER]"
            
            print(f"\n{emoji} {json_badge} Score: {score} | Size: {len(body):,} bytes | Records: {record_count}")
            print(f"   URL: {url[:100]}...")
            
            if score >= 3:
                self.priority_responses.append(response_info)
                if sample:
                    print(f"   Sample: {json.dumps(sample, indent=2, ensure_ascii=False)[:200]}...")
            
        except Exception as e:
            pass
    
    async def sniff(self, wait_seconds: int = 15) -> list[dict]:
        """
        Run the enhanced sniffer.
        
        Args:
            wait_seconds: How long to wait for data after page load
        """
        print(f"""
╔══════════════════════════════════════════════════════════════╗
║       V16 MAP API SNIFFER v2 - Enhanced Reconnaissance       ║
╠══════════════════════════════════════════════════════════════╣
║  Mode: {'HEADLESS' if self.headless else 'VISIBLE BROWSER'}
║  Target: {self.target_url}
║  Wait time: {wait_seconds}s after load
║  Excludes: Google, Facebook, analytics, CDNs
╚══════════════════════════════════════════════════════════════╝
        """)
        
        async with async_playwright() as p:
            # Launch browser
            browser = await p.chromium.launch(
                headless=self.headless,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-infobars",
                    "--disable-dev-shm-usage",
                    "--no-sandbox",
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
                geolocation={"latitude": 40.4168, "longitude": -3.7038},
                permissions=["geolocation"],
            )
            
            page = await context.new_page()
            
            # Attach response handler
            page.on("response", self._handle_response)
            
            try:
                # Navigate to target
                print("\n🌐 Loading page...")
                await page.goto(
                    self.target_url,
                    wait_until="domcontentloaded",
                    timeout=60000,
                )
                
                print("⏳ Waiting for initial render...")
                await page.wait_for_timeout(3000)
                
                # Wait for network to be idle
                print("📡 Waiting for network activity...")
                try:
                    await page.wait_for_load_state("networkidle", timeout=30000)
                except Exception:
                    print("   (networkidle timeout - continuing)")
                
                # Interact with the page to trigger lazy loading
                print("🖱️  Simulating user interaction...")
                
                # Move mouse around
                await page.mouse.move(500, 400)
                await page.wait_for_timeout(1000)
                
                # Try clicking on the map area
                try:
                    await page.mouse.click(600, 400)
                    await page.wait_for_timeout(1000)
                except Exception:
                    pass
                
                # Scroll/zoom to trigger tile loading
                await page.mouse.wheel(0, 300)
                await page.wait_for_timeout(2000)
                
                await page.mouse.wheel(0, -300)
                await page.wait_for_timeout(2000)
                
                # Final wait for any delayed requests
                print(f"⏳ Final wait ({wait_seconds}s)...")
                await page.wait_for_timeout(wait_seconds * 1000)
                
            except Exception as e:
                print(f"\n⚠️ Navigation issue: {e}")
                print("   (May still have captured useful data)")
            
            finally:
                if not self.headless:
                    print("\n🔍 Browser window open for inspection.")
                    print("   Press Enter to close and continue...")
                    await asyncio.get_event_loop().run_in_executor(None, input)
                
                await browser.close()
        
        return self.all_responses
    
    def print_summary(self) -> None:
        """Print summary of discovered endpoints."""
        print(f"\n{'='*60}")
        print(f"📊 SCAN SUMMARY")
        print(f"{'='*60}")
        print(f"Total responses captured: {len(self.all_responses)}")
        print(f"Priority responses (score >= 3): {len(self.priority_responses)}")
        
        if self.priority_responses:
            print(f"\n🎯 TOP PRIORITY RESPONSES:")
            sorted_responses = sorted(
                self.priority_responses,
                key=lambda x: x["score"],
                reverse=True
            )
            for i, resp in enumerate(sorted_responses[:5], 1):
                print(f"\n  {i}. Score: {resp['score']} | Records: {resp['record_count']}")
                print(f"     URL: {resp['url']}")
                if resp.get("sample"):
                    print(f"     Sample: {json.dumps(resp['sample'], ensure_ascii=False)[:150]}...")
    
    def save_results(self) -> None:
        """Save all captured data to files."""
        # Save full report
        report = {
            "target_url": self.target_url,
            "scan_time": datetime.now().isoformat(),
            "total_responses": len(self.all_responses),
            "priority_responses": len(self.priority_responses),
            "all_responses": self.all_responses,
        }
        
        Path("api_discovery_v2.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        print(f"\n📄 Full report saved to: api_discovery_v2.json")
        
        # Save .env if we found good candidates
        if self.priority_responses:
            best = max(self.priority_responses, key=lambda x: x["score"])
            
            env_content = f"""# V16 API Configuration - Captured by sniffer_v2.py
# Generated: {datetime.now().isoformat()}
# Confidence Score: {best['score']}

V16_API_URL="{best['url']}"
V16_API_METHOD="{best['method']}"

# Headers for browser impersonation
"""
            for key, value in best.get("headers", {}).items():
                env_key = f"V16_HEADER_{key.upper().replace('-', '_')}"
                escaped = value.replace('"', '\\"')[:200]
                env_content += f'{env_key}="{escaped}"\n'
            
            Path(".env.captured").write_text(env_content, encoding="utf-8")
            print(f"✅ Best endpoint saved to: .env.captured (score: {best['score']})")


async def main():
    parser = argparse.ArgumentParser(description="V16 Map API Sniffer v2")
    parser.add_argument("--headless", action="store_true", help="Run in headless mode")
    parser.add_argument("--wait", type=int, default=15, help="Wait time in seconds after load")
    args = parser.parse_args()
    
    sniffer = EnhancedAPISniffer(headless=args.headless)
    await sniffer.sniff(wait_seconds=args.wait)
    sniffer.print_summary()
    sniffer.save_results()


if __name__ == "__main__":
    asyncio.run(main())
