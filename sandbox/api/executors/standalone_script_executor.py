#!/usr/bin/env python3
"""
Standalone Script Executor for DinD
Executes scripts in isolated container
"""

import sys
import argparse
import json
import subprocess
import base64
import os
import tempfile
from datetime import datetime

def execute_script(content_b64: str, language: str, timeout: int):
    """Execute script and return results"""
    results = {
        "timestamp": datetime.utcnow().isoformat(),
        "language": language,
        "status": "unknown",
        "stdout": "",
        "stderr": "",
        "exit_code": None,
        "verdict": "unknown",
        "suspicious_indicators": []
    }

    try:
        # Decode content
        script_content = base64.b64decode(content_b64).decode('utf-8')

        # Detect language if auto
        if language == 'auto':
            language = detect_language(script_content)
            results["detected_language"] = language

        # Get interpreter
        interpreters = {
            'python': 'python3',
            'javascript': 'node',
            'bash': 'bash',
            'sh': 'sh'
        }

        interpreter = interpreters.get(language, 'bash')

        # Write to temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix=get_extension(language), delete=False) as f:
            f.write(script_content)
            script_path = f.name

        try:
            # Make executable
            os.chmod(script_path, 0o755)

            # Execute
            process = subprocess.run(
                [interpreter, script_path],
                capture_output=True,
                text=True,
                timeout=timeout
            )

            results["status"] = "completed"
            results["stdout"] = process.stdout[:5000]  # Limit output
            results["stderr"] = process.stderr[:5000]
            results["exit_code"] = process.returncode

            # Analyze for suspicious patterns
            if any(pattern in script_content.lower() for pattern in ['exec', 'eval', 'base64', 'curl', 'wget']):
                results["suspicious_indicators"].append("Suspicious keywords found")
                results["verdict"] = "suspicious"
            elif process.returncode != 0:
                results["verdict"] = "error"
            else:
                results["verdict"] = "benign"

        finally:
            # Cleanup
            if os.path.exists(script_path):
                os.remove(script_path)

    except subprocess.TimeoutExpired:
        results["status"] = "timeout"
        results["verdict"] = "suspicious"
        results["suspicious_indicators"].append("Execution timeout")
    except Exception as e:
        results["status"] = "error"
        results["error"] = str(e)
        results["verdict"] = "error"

    return results

def detect_language(content: str) -> str:
    """Auto-detect script language"""
    content_lower = content.lower().strip()

    if content_lower.startswith('#!'):
        shebang = content_lower.split('\n')[0]
        if 'python' in shebang:
            return 'python'
        elif 'node' in shebang:
            return 'javascript'
        elif 'bash' in shebang:
            return 'bash'

    if any(kw in content_lower for kw in ['import ', 'def ', 'print(']):
        return 'python'
    elif any(kw in content_lower for kw in ['const ', 'let ', 'function ', 'console.log']):
        return 'javascript'

    return 'bash'

def get_extension(language: str) -> str:
    """Get file extension for language"""
    extensions = {
        'python': '.py',
        'javascript': '.js',
        'bash': '.sh',
        'sh': '.sh'
    }
    return extensions.get(language, '.txt')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--content', required=True, help='Base64 encoded script content')
    parser.add_argument('--language', default='auto')
    parser.add_argument('--timeout', type=int, default=60)
    args = parser.parse_args()

    # Execute
    results = execute_script(args.content, args.language, args.timeout)

    # Output with markers
    print("[RESULT]")
    print(json.dumps(results, indent=2))
    print("[/RESULT]")

if __name__ == "__main__":
    main()
