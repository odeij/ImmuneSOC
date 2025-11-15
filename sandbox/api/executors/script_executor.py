"""
Script Executor - Execute scripts in various languages
"""

import asyncio
import logging
import os
import hashlib
import subprocess
import psutil
from typing import Dict, Any, List
from datetime import datetime
import re

logger = logging.getLogger(__name__)

class ScriptExecutor:
    def __init__(self):
        self.artifacts_dir = "/tmp/artifacts"
        os.makedirs(self.artifacts_dir, exist_ok=True)

        # Supported script types and their interpreters
        self.interpreters = {
            "python": "python3",
            "javascript": "node",
            "node": "node",
            "bash": "bash",
            "sh": "sh",
            "powershell": "pwsh"  # PowerShell Core (if installed)
        }

    async def execute(
        self,
        script_content: str,
        timeout: int = 300,
        metadata: Dict[str, Any] = {}
    ) -> Dict[str, Any]:
        """
        Execute a script and monitor behavior

        Args:
            script_content: Script source code
            timeout: Maximum execution time in seconds
            metadata: Additional metadata (script_type, language, etc.)

        Returns:
            Dictionary with execution results
        """
        results = {
            "timestamp": datetime.utcnow().isoformat(),
            "script_info": {},
            "execution": {},
            "network_connections": [],
            "processes": [],
            "suspicious_indicators": [],
            "verdict": "unknown"
        }

        script_path = None

        try:
            # Determine script type
            script_type = metadata.get("script_type") or self._detect_script_type(script_content)
            results["script_info"]["type"] = script_type
            results["script_info"]["size"] = len(script_content)

            # Calculate hash
            script_hash = hashlib.sha256(script_content.encode()).hexdigest()
            results["script_info"]["sha256"] = script_hash

            # Analyze script content for suspicious patterns
            script_analysis = self._analyze_script_content(script_content, script_type)
            results["script_info"]["analysis"] = script_analysis

            # Save script to file
            extension = self._get_extension(script_type)
            filename = f"script_{script_hash[:16]}{extension}"
            script_path = os.path.join(self.artifacts_dir, filename)

            with open(script_path, "w") as f:
                f.write(script_content)

            logger.info(f"Executing {script_type} script: {filename}")

            # Snapshot before execution
            before_processes = self._get_process_list()
            before_network = self._get_network_connections()

            # Execute script
            execution_result = await self._execute_script(script_path, script_type, timeout)
            results["execution"] = execution_result

            # Wait to observe behavior
            await asyncio.sleep(3)

            # Snapshot after execution
            after_processes = self._get_process_list()
            after_network = self._get_network_connections()

            # Detect changes
            new_processes = [p for p in after_processes if p not in before_processes]
            new_connections = [c for c in after_network if c not in before_network]

            results["processes"] = new_processes
            results["network_connections"] = new_connections

            # Analyze for suspicious behavior
            results["suspicious_indicators"] = self._analyze_suspicious_behavior(
                results,
                script_analysis
            )

            # Determine verdict
            results["verdict"] = self._determine_verdict(results)

            logger.info(f"Script execution completed - Verdict: {results['verdict']}")

        except Exception as e:
            logger.error(f"Script execution failed: {str(e)}")
            results["execution"]["status"] = "error"
            results["execution"]["error"] = str(e)
            results["verdict"] = "error"

        finally:
            # Cleanup
            if script_path and os.path.exists(script_path):
                try:
                    os.remove(script_path)
                except:
                    pass

        return results

    def _detect_script_type(self, content: str) -> str:
        """Auto-detect script type from content"""
        content_lower = content.lower().strip()

        # Check shebang
        if content_lower.startswith("#!"):
            shebang = content_lower.split('\n')[0]
            if "python" in shebang:
                return "python"
            elif "node" in shebang or "javascript" in shebang:
                return "javascript"
            elif "bash" in shebang:
                return "bash"
            elif "sh" in shebang:
                return "sh"

        # Check for Python patterns
        if any(keyword in content_lower for keyword in ["import ", "def ", "class ", "print("]):
            return "python"

        # Check for JavaScript patterns
        if any(keyword in content_lower for keyword in ["const ", "let ", "var ", "function ", "require(", "console.log"]):
            return "javascript"

        # Check for PowerShell patterns
        if any(keyword in content_lower for keyword in ["$_", "get-", "set-", "invoke-"]):
            return "powershell"

        # Default to bash
        return "bash"

    def _get_extension(self, script_type: str) -> str:
        """Get file extension for script type"""
        extensions = {
            "python": ".py",
            "javascript": ".js",
            "node": ".js",
            "bash": ".sh",
            "sh": ".sh",
            "powershell": ".ps1"
        }
        return extensions.get(script_type, ".txt")

    async def _execute_script(self, script_path: str, script_type: str, timeout: int) -> Dict:
        """Execute script with appropriate interpreter"""
        result = {
            "status": "unknown",
            "stdout": "",
            "stderr": "",
            "exit_code": None
        }

        try:
            # Get interpreter
            interpreter = self.interpreters.get(script_type, "bash")

            # Check if interpreter exists
            try:
                subprocess.run([interpreter, "--version"], capture_output=True, timeout=5)
            except:
                result["status"] = "error"
                result["error"] = f"Interpreter '{interpreter}' not available"
                return result

            # Build command
            cmd = [interpreter, script_path]

            # Execute with timeout
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=self.artifacts_dir
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout
                )

                result["status"] = "completed"
                result["stdout"] = stdout.decode('utf-8', errors='ignore')[:10000]
                result["stderr"] = stderr.decode('utf-8', errors='ignore')[:10000]
                result["exit_code"] = process.returncode

            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                result["status"] = "timeout"
                result["error"] = f"Execution timed out after {timeout} seconds"

        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    def _analyze_script_content(self, content: str, script_type: str) -> Dict:
        """Analyze script content for suspicious patterns"""
        analysis = {
            "suspicious_keywords": [],
            "obfuscation_detected": False,
            "network_operations": False,
            "file_operations": False,
            "command_execution": False,
            "encoding_operations": False
        }

        content_lower = content.lower()

        # Suspicious keywords
        suspicious_patterns = {
            "network": ["socket", "http", "https", "request", "wget", "curl", "download", "fetch"],
            "file": ["open(", "write", "delete", "rm ", "remove"],
            "command": ["exec", "eval", "system", "subprocess", "popen", "shell"],
            "encoding": ["base64", "encode", "decode", "atob", "btoa", "fromcharcode"]
        }

        for category, keywords in suspicious_patterns.items():
            found = [kw for kw in keywords if kw in content_lower]
            if found:
                analysis["suspicious_keywords"].extend(found)
                if category == "network":
                    analysis["network_operations"] = True
                elif category == "file":
                    analysis["file_operations"] = True
                elif category == "command":
                    analysis["command_execution"] = True
                elif category == "encoding":
                    analysis["encoding_operations"] = True

        # Check for obfuscation
        if script_type == "javascript":
            # Check for heavily obfuscated JS
            if content.count("\\x") > 10 or content.count("\\u") > 10:
                analysis["obfuscation_detected"] = True
            if re.search(r'eval\s*\(', content, re.IGNORECASE):
                analysis["obfuscation_detected"] = True

        elif script_type == "python":
            # Check for obfuscated Python
            if "exec(" in content_lower or "compile(" in content_lower:
                analysis["obfuscation_detected"] = True

        elif script_type in ["bash", "sh"]:
            # Check for obfuscated shell scripts
            if content.count("$((") > 5 or re.search(r'\$\{[^}]{20,}\}', content):
                analysis["obfuscation_detected"] = True

        return analysis

    def _get_process_list(self) -> List[Dict]:
        """Get current process list"""
        processes = []
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    processes.append({
                        "pid": proc.info['pid'],
                        "name": proc.info['name'],
                        "cmdline": ' '.join(proc.info['cmdline']) if proc.info['cmdline'] else ""
                    })
                except:
                    pass
        except:
            pass
        return processes

    def _get_network_connections(self) -> List[Dict]:
        """Get current network connections"""
        connections = []
        try:
            for conn in psutil.net_connections():
                if conn.status == 'ESTABLISHED':
                    connections.append({
                        "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                        "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        "status": conn.status
                    })
        except:
            pass
        return connections

    def _analyze_suspicious_behavior(self, results: Dict, script_analysis: Dict) -> List[Dict]:
        """Analyze execution results for suspicious behavior"""
        indicators = []

        # Check script content analysis
        if script_analysis["obfuscation_detected"]:
            indicators.append({
                "type": "obfuscation",
                "severity": "high",
                "description": "Script contains obfuscation techniques"
            })

        if script_analysis["command_execution"]:
            indicators.append({
                "type": "command_execution",
                "severity": "high",
                "description": "Script contains command execution functions"
            })

        if script_analysis["encoding_operations"]:
            indicators.append({
                "type": "encoding",
                "severity": "medium",
                "description": "Script performs encoding/decoding operations"
            })

        # Check runtime behavior
        if results["network_connections"]:
            indicators.append({
                "type": "network_activity",
                "severity": "high",
                "description": f"Script established {len(results['network_connections'])} network connection(s)",
                "details": results["network_connections"]
            })

        if results["processes"]:
            indicators.append({
                "type": "process_creation",
                "severity": "medium",
                "description": f"Script spawned {len(results['processes'])} new process(es)",
                "details": [p["name"] for p in results["processes"]]
            })

        # Check execution results
        if results["execution"].get("status") == "timeout":
            indicators.append({
                "type": "timeout",
                "severity": "medium",
                "description": "Script execution timed out - possible infinite loop or slow operation"
            })

        return indicators

    def _determine_verdict(self, results: Dict) -> str:
        """Determine verdict based on analysis"""
        high_severity = sum(1 for ind in results["suspicious_indicators"] if ind["severity"] == "high")
        medium_severity = sum(1 for ind in results["suspicious_indicators"] if ind["severity"] == "medium")

        if results["execution"].get("status") == "error":
            return "error"

        if high_severity >= 2:
            return "malicious"
        elif high_severity >= 1:
            return "suspicious"
        elif medium_severity >= 3:
            return "suspicious"
        elif medium_severity >= 1:
            return "potentially_suspicious"
        else:
            return "benign"
