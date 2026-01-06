"""
Decoder Probe - V16 API Payload Decoder

Uses Playwright to bypass WAF protection and decode the Base64 API payload.

Strategies:
1. Base64 -> UTF-8 JSON
2. Base64 -> GZIP -> JSON
3. Base64 -> XOR -> JSON
4. Custom obfuscation (analyze app.js patterns)

Usage:
    python decoder_probe.py
"""

import asyncio
import base64
import gzip
import json
import zlib
from datetime import datetime
from pathlib import Path
from typing import Optional

from playwright.async_api import async_playwright, Response


# =============================================================================
# Decoder Strategies
# =============================================================================

class PayloadDecoder:
    """
    Multi-strategy decoder for obfuscated API responses.
    """
    
    @staticmethod
    def try_base64_variants(data: str) -> Optional[bytes]:
        """Try various Base64 decoding methods."""
        # Clean up the data
        clean_data = data.strip()
        
        # Try standard base64
        for padding in ['', '=', '==', '===']:
            try:
                decoded = base64.b64decode(clean_data + padding)
                return decoded
            except Exception:
                pass
        
        # Try URL-safe base64
        for padding in ['', '=', '==', '===']:
            try:
                decoded = base64.urlsafe_b64decode(clean_data + padding)
                return decoded
            except Exception:
                pass
        
        return None
    
    @staticmethod
    def try_gzip_decompress(data: bytes) -> Optional[bytes]:
        """Try GZIP decompression."""
        try:
            return gzip.decompress(data)
        except Exception:
            pass
        
        try:
            return zlib.decompress(data)
        except Exception:
            pass
        
        try:
            # Zlib with different wbits
            return zlib.decompress(data, -zlib.MAX_WBITS)
        except Exception:
            pass
        
        return None
    
    @staticmethod
    def try_xor_decode(data: bytes, keys: list[bytes] = None) -> list[tuple[bytes, bytes]]:
        """Try XOR decryption with common keys."""
        if keys is None:
            keys = [
                b"v16", b"V16", b"dgt", b"DGT", 
                b"baliza", b"key", b"secret",
                b"api", b"map", b"data",
            ]
        
        results = []
        for key in keys:
            result = bytearray()
            for i, byte in enumerate(data):
                result.append(byte ^ key[i % len(key)])
            results.append((key, bytes(result)))
        
        return results
    
    @staticmethod
    def looks_like_json(data: bytes) -> bool:
        """Quick check if data looks like JSON."""
        try:
            text = data.decode('utf-8', errors='ignore')[:100]
            return text.strip().startswith(('{', '['))
        except Exception:
            return False
    
    @classmethod
    def decode(cls, raw_response: str) -> dict:
        """
        Attempt to decode the API response.
        
        Returns dict with:
        - success: bool
        - method: decoding method used
        - data: decoded data (if successful)
        - error: error message (if failed)
        """
        result = {
            "success": False,
            "method": None,
            "data": None,
            "error": None,
            "raw_preview": raw_response[:200] if raw_response else None,
        }
        
        # Strategy 0: Direct JSON
        try:
            parsed = json.loads(raw_response)
            result["success"] = True
            result["method"] = "direct_json"
            result["data"] = parsed
            return result
        except json.JSONDecodeError:
            pass
        
        # Strategy 1: Base64 decode
        decoded_bytes = cls.try_base64_variants(raw_response)
        
        if decoded_bytes:
            # Strategy 1a: Base64 -> JSON
            try:
                text = decoded_bytes.decode('utf-8')
                parsed = json.loads(text)
                result["success"] = True
                result["method"] = "base64_json"
                result["data"] = parsed
                return result
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            
            # Strategy 1b: Base64 -> GZIP -> JSON
            decompressed = cls.try_gzip_decompress(decoded_bytes)
            if decompressed:
                try:
                    text = decompressed.decode('utf-8')
                    parsed = json.loads(text)
                    result["success"] = True
                    result["method"] = "base64_gzip_json"
                    result["data"] = parsed
                    return result
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            
            # Strategy 1c: Base64 -> XOR -> JSON
            # Known key from app.js analysis: "utf-8"
            keys_to_try = [b"utf-8", b"v16", b"dgt", b"baliza", b"key"]
            xor_results = cls.try_xor_decode(decoded_bytes, keys=keys_to_try)
            
            for key, xor_decoded in xor_results:
                try:
                    text = xor_decoded.decode('utf-8')
                    parsed = json.loads(text)
                    result["success"] = True
                    result["method"] = f"base64_xor({key.decode()})_json"
                    result["data"] = parsed
                    return result
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
            
            # Strategy 1d: Base64 -> GZIP -> XOR -> JSON
            if decompressed:
                xor_results = cls.try_xor_decode(decompressed)
                for key, xor_decoded in xor_results:
                    try:
                        text = xor_decoded.decode('utf-8')
                        parsed = json.loads(text)
                        result["success"] = True
                        result["method"] = f"base64_gzip_xor({key.decode()})_json"
                        result["data"] = parsed
                        return result
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
            
            # Save partial decode info for debugging
            result["decoded_bytes_preview"] = decoded_bytes[:200].hex()
            result["decoded_text_preview"] = decoded_bytes[:200].decode('utf-8', errors='replace')
        
        result["error"] = "All decoding strategies failed"
        return result


# =============================================================================
# Browser-Based API Interceptor
# =============================================================================

class BrowserAPIProbe:
    """
    Uses Playwright to intercept API responses from the browser.
    """
    
    def __init__(self, target_url: str = "https://mapabalizasv16.es/"):
        self.target_url = target_url
        self.api_pattern = "api.mapabalizasv16.es/api/v16"
        self.captured_response: Optional[str] = None
        self.response_headers: dict = {}
    
    async def _handle_response(self, response: Response) -> None:
        """Intercept and capture the API response."""
        if self.api_pattern in response.url:
            print(f"\n🎯 API Response Intercepted!")
            print(f"   URL: {response.url}")
            print(f"   Status: {response.status}")
            print(f"   Content-Type: {response.headers.get('content-type', 'unknown')}")
            
            try:
                self.captured_response = await response.text()
                self.response_headers = dict(response.headers)
                print(f"   Size: {len(self.captured_response):,} bytes")
                print(f"   Preview: {self.captured_response[:100]}...")
            except Exception as e:
                print(f"   ❌ Error reading response: {e}")
    
    async def probe(self, wait_seconds: int = 15) -> dict:
        """
        Navigate to the map and capture the API response.
        
        Returns decoded data or diagnostic info.
        """
        print(f"""
╔═══════════════════════════════════════════════════════════╗
║       V16 DECODER PROBE - Browser-Based Interception      ║
╠═══════════════════════════════════════════════════════════╣
║  Target: {self.target_url}
║  API Pattern: {self.api_pattern}
║  Wait Time: {wait_seconds}s
╚═══════════════════════════════════════════════════════════╝
        """)
        
        async with async_playwright() as p:
            # Launch browser
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-dev-shm-usage",
                ]
            )
            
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
            page.on("response", self._handle_response)
            
            try:
                print("🌐 Loading page...")
                await page.goto(
                    self.target_url,
                    wait_until="domcontentloaded",
                    timeout=60000,
                )
                
                print("⏳ Waiting for API call...")
                await page.wait_for_timeout(5000)
                
                # Interact to trigger lazy loading
                await page.mouse.move(500, 400)
                await page.mouse.click(600, 400)
                await page.wait_for_timeout(2000)
                
                # Final wait
                await page.wait_for_timeout(wait_seconds * 1000)
                
            except Exception as e:
                print(f"⚠️ Navigation error: {e}")
            finally:
                await browser.close()
        
        # Process captured response
        if not self.captured_response:
            return {
                "success": False,
                "error": "No API response captured",
            }
        
        print("\n" + "="*60)
        print("🔓 DECODING PAYLOAD...")
        print("="*60)
        
        # Decode
        result = PayloadDecoder.decode(self.captured_response)
        result["raw_size"] = len(self.captured_response)
        result["response_headers"] = self.response_headers
        
        return result


# =============================================================================
# Main
# =============================================================================

async def main():
    probe = BrowserAPIProbe()
    result = await probe.probe(wait_seconds=10)
    
    print("\n" + "="*60)
    print("📊 PROBE RESULTS")
    print("="*60)
    
    if result.get("success"):
        print(f"✅ SUCCESS! Decoding method: {result['method']}")
        print(f"   Data type: {type(result['data'])}")
        
        data = result['data']
        if isinstance(data, list):
            print(f"   Record count: {len(data)}")
            if data:
                print(f"   First record: {json.dumps(data[0], indent=2, ensure_ascii=False)[:500]}")
        elif isinstance(data, dict):
            print(f"   Keys: {list(data.keys())[:10]}")
            # Check for nested arrays
            for key, value in data.items():
                if isinstance(value, list):
                    print(f"   {key}: {len(value)} items")
                    if value:
                        print(f"   First item: {json.dumps(value[0], indent=2, ensure_ascii=False)[:300]}")
                    break
        
        # Save decoded JSON
        output_file = Path("decoded_sample.json")
        output_file.write_text(
            json.dumps(result['data'], indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        print(f"\n✅ Saved to: {output_file.absolute()}")
        
    else:
        print(f"❌ FAILED: {result.get('error')}")
        
        if result.get('decoded_bytes_preview'):
            print(f"\n   Decoded bytes (hex): {result['decoded_bytes_preview'][:100]}...")
        if result.get('decoded_text_preview'):
            print(f"   Decoded text preview: {result['decoded_text_preview'][:200]}...")
        if result.get('raw_preview'):
            print(f"   Raw response preview: {result['raw_preview'][:200]}...")
        
        # Save diagnostic info
        diag_file = Path("decode_diagnostic.json")
        diag_file.write_text(
            json.dumps({
                "timestamp": datetime.now().isoformat(),
                "result": {k: v for k, v in result.items() if k != 'data'},
                "raw_response": probe.captured_response[:5000] if probe.captured_response else None,
            }, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        print(f"\n📄 Diagnostic saved to: {diag_file.absolute()}")


if __name__ == "__main__":
    asyncio.run(main())
