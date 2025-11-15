"""
URL Executor - Visit URLs with headless browser and capture artifacts
"""

import asyncio
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from playwright.async_api import async_playwright, Browser, Page
import json
import hashlib
import base64

logger = logging.getLogger(__name__)

class URLExecutor:
    def __init__(self):
        self.browser: Optional[Browser] = None
        self.network_requests: List[Dict] = []
        self.console_logs: List[Dict] = []
        self.alerts: List[str] = []

    async def execute(
        self,
        url: str,
        timeout: int = 300,
        metadata: Dict[str, Any] = {}
    ) -> Dict[str, Any]:
        """
        Visit a URL with headless browser and capture all artifacts

        Args:
            url: URL to visit
            timeout: Maximum execution time in seconds
            metadata: Additional metadata

        Returns:
            Dictionary with captured artifacts
        """
        logger.info(f"Executing URL: {url}")

        results = {
            "url": url,
            "timestamp": datetime.utcnow().isoformat(),
            "status": "unknown",
            "screenshots": [],
            "network_traffic": [],
            "console_logs": [],
            "cookies": [],
            "local_storage": {},
            "redirects": [],
            "forms": [],
            "links": [],
            "scripts": [],
            "iframes": [],
            "suspicious_indicators": [],
            "verdict": "unknown"
        }

        try:
            async with async_playwright() as p:
                # Launch browser
                self.browser = await p.chromium.launch(
                    headless=True,
                    args=[
                        '--no-sandbox',
                        '--disable-setuid-sandbox',
                        '--disable-dev-shm-usage',
                        '--disable-gpu'
                    ]
                )

                # Create context
                context = await self.browser.new_context(
                    viewport={'width': 1920, 'height': 1080},
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                )

                # Create page
                page = await context.new_page()

                # Setup event listeners
                self._setup_listeners(page)

                # Navigate to URL with timeout
                try:
                    response = await asyncio.wait_for(
                        page.goto(url, wait_until='networkidle', timeout=timeout * 1000),
                        timeout=timeout
                    )

                    results["status"] = response.status if response else "unknown"
                    results["final_url"] = page.url

                    # Check for redirects
                    if page.url != url:
                        results["redirects"].append({
                            "from": url,
                            "to": page.url,
                            "status": response.status if response else None
                        })

                    # Wait a bit for JavaScript to execute
                    await asyncio.sleep(5)

                    # Capture screenshot
                    screenshot = await page.screenshot(full_page=True)
                    results["screenshots"].append({
                        "type": "full_page",
                        "data": base64.b64encode(screenshot).decode('utf-8'),
                        "timestamp": datetime.utcnow().isoformat()
                    })

                    # Extract page information
                    results["title"] = await page.title()

                    # Get cookies
                    cookies = await context.cookies()
                    results["cookies"] = [
                        {
                            "name": cookie["name"],
                            "value": cookie["value"],
                            "domain": cookie["domain"],
                            "path": cookie["path"],
                            "secure": cookie.get("secure", False),
                            "httpOnly": cookie.get("httpOnly", False)
                        }
                        for cookie in cookies
                    ]

                    # Get local storage
                    try:
                        local_storage = await page.evaluate("() => Object.assign({}, window.localStorage)")
                        results["local_storage"] = local_storage
                    except:
                        pass

                    # Extract links
                    links = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('a')).map(a => ({
                            href: a.href,
                            text: a.innerText,
                            target: a.target
                        }))
                    """)
                    results["links"] = links[:100]  # Limit to first 100

                    # Extract forms
                    forms = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('form')).map(form => ({
                            action: form.action,
                            method: form.method,
                            inputs: Array.from(form.querySelectorAll('input')).map(input => ({
                                type: input.type,
                                name: input.name
                            }))
                        }))
                    """)
                    results["forms"] = forms

                    # Extract scripts
                    scripts = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('script')).map(script => ({
                            src: script.src,
                            inline: script.src ? false : true,
                            content: script.src ? null : script.innerText.substring(0, 500)
                        }))
                    """)
                    results["scripts"] = scripts[:50]  # Limit to first 50

                    # Extract iframes
                    iframes = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('iframe')).map(iframe => ({
                            src: iframe.src,
                            sandbox: iframe.sandbox.toString()
                        }))
                    """)
                    results["iframes"] = iframes

                    # Copy network traffic
                    results["network_traffic"] = self.network_requests

                    # Copy console logs
                    results["console_logs"] = self.console_logs

                    # Analyze for suspicious indicators
                    results["suspicious_indicators"] = self._analyze_suspicious_indicators(results)

                    # Determine verdict
                    results["verdict"] = self._determine_verdict(results)

                    logger.info(f"URL execution completed: {url} - Verdict: {results['verdict']}")

                except asyncio.TimeoutError:
                    logger.warning(f"URL execution timed out: {url}")
                    results["status"] = "timeout"
                    results["verdict"] = "suspicious"
                    results["suspicious_indicators"].append({
                        "type": "timeout",
                        "description": "Page load timed out - possible slow loading or infinite loops"
                    })

                finally:
                    await context.close()
                    await self.browser.close()

        except Exception as e:
            logger.error(f"URL execution failed: {url} - {str(e)}")
            results["status"] = "error"
            results["error"] = str(e)
            results["verdict"] = "error"

        return results

    def _setup_listeners(self, page: Page):
        """Setup event listeners for the page"""

        # Reset storage
        self.network_requests = []
        self.console_logs = []
        self.alerts = []

        # Network request listener
        async def on_request(request):
            self.network_requests.append({
                "url": request.url,
                "method": request.method,
                "resource_type": request.resource_type,
                "timestamp": datetime.utcnow().isoformat()
            })

        # Console log listener
        async def on_console(msg):
            self.console_logs.append({
                "type": msg.type,
                "text": msg.text,
                "timestamp": datetime.utcnow().isoformat()
            })

        # Dialog listener (alerts, confirms, prompts)
        async def on_dialog(dialog):
            self.alerts.append(dialog.message)
            await dialog.dismiss()

        page.on("request", on_request)
        page.on("console", on_console)
        page.on("dialog", on_dialog)

    def _analyze_suspicious_indicators(self, results: Dict) -> List[Dict]:
        """Analyze results for suspicious indicators"""
        indicators = []

        # Check for suspicious redirects
        if results["redirects"]:
            for redirect in results["redirects"]:
                if redirect["to"] != results["url"]:
                    indicators.append({
                        "type": "redirect",
                        "severity": "medium",
                        "description": f"Redirect from {redirect['from']} to {redirect['to']}"
                    })

        # Check for external scripts
        external_scripts = [s for s in results["scripts"] if s.get("src") and not s["src"].startswith(results["url"][:20])]
        if len(external_scripts) > 10:
            indicators.append({
                "type": "external_scripts",
                "severity": "low",
                "description": f"High number of external scripts: {len(external_scripts)}"
            })

        # Check for iframes
        if results["iframes"]:
            indicators.append({
                "type": "iframes",
                "severity": "medium",
                "description": f"Page contains {len(results['iframes'])} iframe(s)"
            })

        # Check for forms with password fields
        for form in results["forms"]:
            password_inputs = [i for i in form["inputs"] if i["type"] == "password"]
            if password_inputs:
                indicators.append({
                    "type": "password_form",
                    "severity": "high",
                    "description": f"Form with password field found: {form['action']}"
                })

        # Check for suspicious console errors
        errors = [log for log in results["console_logs"] if log["type"] == "error"]
        if len(errors) > 5:
            indicators.append({
                "type": "console_errors",
                "severity": "low",
                "description": f"High number of console errors: {len(errors)}"
            })

        # Check for suspicious network requests (non-HTTPS)
        http_requests = [req for req in results["network_traffic"] if req["url"].startswith("http://")]
        if http_requests:
            indicators.append({
                "type": "insecure_requests",
                "severity": "medium",
                "description": f"Page makes {len(http_requests)} insecure HTTP requests"
            })

        # Check for Base64 in scripts (possible obfuscation)
        for script in results["scripts"]:
            if script.get("content") and ("atob" in script["content"] or "btoa" in script["content"]):
                indicators.append({
                    "type": "obfuscation",
                    "severity": "high",
                    "description": "Script contains base64 encoding/decoding - possible obfuscation"
                })

        return indicators

    def _determine_verdict(self, results: Dict) -> str:
        """Determine overall verdict based on analysis"""

        # Count high severity indicators
        high_severity = sum(1 for ind in results["suspicious_indicators"] if ind["severity"] == "high")
        medium_severity = sum(1 for ind in results["suspicious_indicators"] if ind["severity"] == "medium")

        if results["status"] == "timeout":
            return "suspicious"

        if high_severity >= 2:
            return "malicious"
        elif high_severity >= 1 or medium_severity >= 3:
            return "suspicious"
        elif medium_severity >= 1:
            return "potentially_suspicious"
        else:
            return "benign"
