"""
SOC AI Agent - Sandbox API Server
Universal execution environment for analyzing suspicious artifacts
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
import asyncio
import os
import logging
from datetime import datetime

# Import executors
from executors.url_executor import URLExecutor
from executors.file_executor import FileExecutor
from executors.script_executor import ScriptExecutor

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="SOC AI Agent Sandbox API",
    description="Universal execution environment for security analysis",
    version="1.0.0"
)

# Initialize executors
url_executor = URLExecutor()
file_executor = FileExecutor()
script_executor = ScriptExecutor()

# Request models
class ExecutionRequest(BaseModel):
    type: str = Field(..., description="Artifact type: url, file, or script")
    content: str = Field(..., description="Artifact content (URL, base64 file, or script code)")
    timeout: Optional[int] = Field(default=300, description="Execution timeout in seconds")
    metadata: Optional[Dict[str, Any]] = Field(default={}, description="Additional metadata")

class ExecutionResponse(BaseModel):
    execution_id: str
    status: str
    artifact_type: str
    started_at: str
    completed_at: Optional[str] = None
    results: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

# Storage for async executions
executions: Dict[str, ExecutionResponse] = {}

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "SOC AI Agent Sandbox",
        "status": "operational",
        "version": "1.0.0",
        "capabilities": ["url", "file", "script"]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "executors": {
            "url": "ready",
            "file": "ready",
            "script": "ready"
        }
    }

@app.post("/execute", response_model=ExecutionResponse)
async def execute_artifact(request: ExecutionRequest):
    """
    Execute an artifact in the sandbox

    Supported types:
    - url: Execute and analyze a URL (visit with headless browser)
    - file: Execute a file (binary, script, document)
    - script: Execute a script (Python, Node.js, PowerShell, bash)
    """
    execution_id = f"exec_{datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')}"

    logger.info(f"Starting execution {execution_id} for type: {request.type}")

    try:
        # Route to appropriate executor
        if request.type == "url":
            results = await url_executor.execute(
                request.content,
                timeout=request.timeout,
                metadata=request.metadata
            )
        elif request.type == "file":
            results = await file_executor.execute(
                request.content,
                timeout=request.timeout,
                metadata=request.metadata
            )
        elif request.type == "script":
            results = await script_executor.execute(
                request.content,
                timeout=request.timeout,
                metadata=request.metadata
            )
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported artifact type: {request.type}. Supported: url, file, script"
            )

        # Create response
        response = ExecutionResponse(
            execution_id=execution_id,
            status="completed",
            artifact_type=request.type,
            started_at=datetime.utcnow().isoformat(),
            completed_at=datetime.utcnow().isoformat(),
            results=results
        )

        logger.info(f"Execution {execution_id} completed successfully")
        return response

    except asyncio.TimeoutError:
        logger.error(f"Execution {execution_id} timed out")
        raise HTTPException(
            status_code=408,
            detail=f"Execution timed out after {request.timeout} seconds"
        )
    except Exception as e:
        logger.error(f"Execution {execution_id} failed: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail=f"Execution failed: {str(e)}"
        )

@app.post("/execute/async")
async def execute_artifact_async(request: ExecutionRequest, background_tasks: BackgroundTasks):
    """Execute artifact asynchronously and return execution ID"""
    execution_id = f"exec_{datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')}"

    # Create initial execution record
    executions[execution_id] = ExecutionResponse(
        execution_id=execution_id,
        status="running",
        artifact_type=request.type,
        started_at=datetime.utcnow().isoformat()
    )

    # Add to background tasks
    background_tasks.add_task(execute_in_background, execution_id, request)

    return {"execution_id": execution_id, "status": "running"}

@app.get("/execution/{execution_id}", response_model=ExecutionResponse)
async def get_execution_status(execution_id: str):
    """Get status and results of an async execution"""
    if execution_id not in executions:
        raise HTTPException(status_code=404, detail="Execution not found")
    return executions[execution_id]

@app.delete("/cleanup")
async def cleanup_sandbox():
    """Clean up sandbox environment (remove temp files, reset state)"""
    try:
        # Clean up temporary directories
        os.system("rm -rf /tmp/artifacts/*")
        os.system("rm -rf /tmp/results/*")
        os.system("rm -rf /tmp/captures/*")

        logger.info("Sandbox cleanup completed")
        return {"status": "cleaned", "timestamp": datetime.utcnow().isoformat()}
    except Exception as e:
        logger.error(f"Cleanup failed: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Cleanup failed: {str(e)}")

async def execute_in_background(execution_id: str, request: ExecutionRequest):
    """Background task for async execution"""
    try:
        # Execute based on type
        if request.type == "url":
            results = await url_executor.execute(request.content, request.timeout, request.metadata)
        elif request.type == "file":
            results = await file_executor.execute(request.content, request.timeout, request.metadata)
        elif request.type == "script":
            results = await script_executor.execute(request.content, request.timeout, request.metadata)
        else:
            results = {"error": f"Unsupported type: {request.type}"}

        # Update execution record
        executions[execution_id] = ExecutionResponse(
            execution_id=execution_id,
            status="completed",
            artifact_type=request.type,
            started_at=executions[execution_id].started_at,
            completed_at=datetime.utcnow().isoformat(),
            results=results
        )
    except Exception as e:
        executions[execution_id] = ExecutionResponse(
            execution_id=execution_id,
            status="failed",
            artifact_type=request.type,
            started_at=executions[execution_id].started_at,
            completed_at=datetime.utcnow().isoformat(),
            error=str(e)
        )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
