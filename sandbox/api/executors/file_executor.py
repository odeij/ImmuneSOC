"""
File Executor - Execute files and monitor behavior
"""

import asyncio
import logging
import os
import base64
import hashlib
import subprocess
import psutil
from typing import Dict, Any, List, Optional
from datetime import datetime
import magic  # python-magic for file type detection

logger = logging.getLogger(__name__)

class FileExecutor:
    def __init__(self):
        self.artifacts_dir = "/tmp/artifacts"
        self.results_dir = "/tmp/results"
        os.makedirs(self.artifacts_dir, exist_ok=True)
        os.makedirs(self.results_dir, exist_ok=True)

    async def execute(
        self,
        file_content: str,
        timeout: int = 300,
        metadata: Dict[str, Any] = {}
    ) -> Dict[str, Any]:
        """
        Execute a file and monitor behavior

        Args:
            file_content: Base64 encoded file content
            timeout: Maximum execution time in seconds
            metadata: Additional metadata (filename, file_type, etc.)

        Returns:
            Dictionary with execution results
        """
        results = {
            "timestamp": datetime.utcnow().isoformat(),
            "file_info": {},
            "execution": {},
            "network_connections": [],
            "file_changes": [],
            "processes": [],
            "verdict": "unknown"
        }

        file_path = None

        try:
            # Decode file content
            file_data = base64.b64decode(file_content)

            # Calculate file hash
            file_hash = hashlib.sha256(file_data).hexdigest()
            results["file_info"]["sha256"] = file_hash

            # Save file to disk
            filename = metadata.get("filename", f"artifact_{file_hash[:16]}")
            file_path = os.path.join(self.artifacts_dir, filename)

            with open(file_path, "wb") as f:
                f.write(file_data)

            # Get file type
            file_type = self._get_file_type(file_path)
            results["file_info"]["type"] = file_type
            results["file_info"]["size"] = len(file_data)
            results["file_info"]["path"] = file_path

            logger.info(f"Executing file: {filename} (type: {file_type}, size: {len(file_data)})")

            # Snapshot before execution
            before_processes = self._get_process_list()
            before_network = self._get_network_connections()

            # Execute based on file type
            execution_result = await self._execute_file(file_path, file_type, timeout)
            results["execution"] = execution_result

            # Wait a bit to observe behavior
            await asyncio.sleep(5)

            # Snapshot after execution
            after_processes = self._get_process_list()
            after_network = self._get_network_connections()

            # Detect new processes
            new_processes = [p for p in after_processes if p not in before_processes]
            results["processes"] = new_processes

            # Detect new network connections
            new_connections = [c for c in after_network if c not in before_network]
            results["network_connections"] = new_connections

            # Analyze for suspicious behavior
            results["suspicious_indicators"] = self._analyze_suspicious_behavior(results)

            # Determine verdict
            results["verdict"] = self._determine_verdict(results)

            logger.info(f"File execution completed: {filename} - Verdict: {results['verdict']}")

        except Exception as e:
            logger.error(f"File execution failed: {str(e)}")
            results["execution"]["status"] = "error"
            results["execution"]["error"] = str(e)
            results["verdict"] = "error"

        finally:
            # Cleanup
            if file_path and os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except:
                    pass

        return results

    def _get_file_type(self, file_path: str) -> str:
        """Detect file type"""
        try:
            # Use file command
            result = subprocess.run(
                ["file", "-b", file_path],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.stdout.strip()
        except:
            return "unknown"

    async def _execute_file(self, file_path: str, file_type: str, timeout: int) -> Dict:
        """Execute file based on type"""
        result = {
            "status": "unknown",
            "stdout": "",
            "stderr": "",
            "exit_code": None
        }

        try:
            # Make file executable if it's a script or binary
            os.chmod(file_path, 0o755)

            # Determine execution method
            if "python" in file_type.lower() or file_path.endswith(".py"):
                cmd = ["python3", file_path]
            elif "shell script" in file_type.lower() or file_path.endswith(".sh"):
                cmd = ["bash", file_path]
            elif "javascript" in file_type.lower() or file_path.endswith(".js"):
                cmd = ["node", file_path]
            elif "executable" in file_type.lower() or "ELF" in file_type:
                cmd = [file_path]
            else:
                # Try to execute directly
                cmd = [file_path]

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
                result["stdout"] = stdout.decode('utf-8', errors='ignore')[:10000]  # Limit output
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

    def _analyze_suspicious_behavior(self, results: Dict) -> List[Dict]:
        """Analyze execution results for suspicious behavior"""
        indicators = []

        # Check for new network connections
        if results["network_connections"]:
            indicators.append({
                "type": "network_activity",
                "severity": "high",
                "description": f"File established {len(results['network_connections'])} network connection(s)",
                "details": results["network_connections"]
            })

        # Check for new processes
        if results["processes"]:
            indicators.append({
                "type": "process_creation",
                "severity": "medium",
                "description": f"File spawned {len(results['processes'])} new process(es)",
                "details": [p["name"] for p in results["processes"]]
            })

        # Check for execution errors
        if results["execution"].get("status") == "error":
            indicators.append({
                "type": "execution_error",
                "severity": "low",
                "description": "File execution resulted in error",
                "details": results["execution"].get("error", "")
            })

        # Check stderr output for suspicious patterns
        stderr = results["execution"].get("stderr", "")
        if any(pattern in stderr.lower() for pattern in ["permission denied", "segmentation fault", "core dumped"]):
            indicators.append({
                "type": "suspicious_errors",
                "severity": "medium",
                "description": "Suspicious error patterns detected in stderr"
            })

        return indicators

    def _determine_verdict(self, results: Dict) -> str:
        """Determine verdict based on behavior"""
        high_severity = sum(1 for ind in results.get("suspicious_indicators", []) if ind["severity"] == "high")
        medium_severity = sum(1 for ind in results.get("suspicious_indicators", []) if ind["severity"] == "medium")

        if results["execution"].get("status") == "error":
            return "error"

        if high_severity >= 1:
            return "malicious"
        elif medium_severity >= 2:
            return "suspicious"
        elif medium_severity >= 1:
            return "potentially_suspicious"
        else:
            return "benign"
