#!/usr/bin/env python3
"""
Standalone URL Executor for DinD
Executes in isolated container, outputs JSON results
"""

import sys
import argparse
import json
import asyncio
from datetime import datetime
from playwright.async_api import async_playwright
import base64

async def execute_url(url: str, timeout: int):
    """Execute URL and return results"""
    results = {
        "url": url,
        "timestamp": datetime.utcnow().isoformat(),
        "status": "unknown",
        "screenshots": [],
        "network_requests": [],
        "console_logs": [],
        "verdict": "unknown",
        "suspicious_indicators": []
    }

    network_requests = []
    console_logs = []

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=['--no-sandbox', '--disable-setuid-sandbox']
            )

            context = await browser.new_context(
                viewport={'width': 1920, 'height': 1080}
            )

            page = await context.new_page()

            # Setup listeners
            page.on("request", lambda req: network_requests.append({
                "url": req.url,
                "method": req.method,
                "type": req.resource_type
            }))

            page.on("console", lambda msg: console_logs.append({
                "type": msg.type,
                "text": msg.text
            }))

            # Navigate
            response = await asyncio.wait_for(
                page.goto(url, wait_until='networkidle', timeout=timeout * 1000),
                timeout=timeout
            )

            results["status"] = response.status if response else "unknown"
            results["final_url"] = page.url
            results["title"] = await page.title()

            # Wait for JS
            await asyncio.sleep(3)

            # Screenshot
            screenshot = await page.screenshot(full_page=True)
            results["screenshots"].append({
                "data": base64.b64encode(screenshot).decode('utf-8')[:1000]  # Truncate for output
            })

            results["network_requests"] = network_requests[:20]  # Limit
            results["console_logs"] = console_logs[:20]

            # Simple verdict
            if len(network_requests) > 50:
                results["suspicious_indicators"].append("High network activity")
                results["verdict"] = "suspicious"
            elif response and response.status >= 400:
                results["verdict"] = "error"
            else:
                results["verdict"] = "benign"

            await browser.close()

    except asyncio.TimeoutError:
        results["status"] = "timeout"
        results["verdict"] = "suspicious"
        results["suspicious_indicators"].append("Page load timeout")
    except Exception as e:
        results["status"] = "error"
        results["error"] = str(e)
        results["verdict"] = "error"

    return results

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--url', required=True)
    parser.add_argument('--timeout', type=int, default=60)
    args = parser.parse_args()

    # Execute
    results = asyncio.run(execute_url(args.url, args.timeout))

    # Output with markers for parsing
    print("[RESULT]")
    print(json.dumps(results, indent=2))
    print("[/RESULT]")

if __name__ == "__main__":
    main()
