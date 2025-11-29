from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uuid
from typing import Dict, List
from datetime import datetime
from workflow import (
    run_footprinting,
    run_scanning,
    run_exploitation,
    run_post_exploitation,
    run_persistence,
    run_reporting
)

app = FastAPI()

# Enable CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for scan results
scans: Dict[str, Dict] = {}

class ScanRequest(BaseModel):
    target_url: str

class ScanStatus(BaseModel):
    id: str
    status: str
    step: int
    logs: List[str]
    vulns: int
    results: Dict

async def perform_pentest(scan_id: str, target_url: str):
    scans[scan_id]["status"] = "running"
    domain = target_url.replace("https://", "").replace("http://", "").split("/")[0]
    
    # Helper to add log
    def add_log(msg: str):
        timestamp = datetime.now().strftime("%H:%M:%S")
        scans[scan_id]["logs"].append(f"[{timestamp}] {msg}")

    try:
        # Step 1: Footprinting
        scans[scan_id]["step"] = 0
        await run_footprinting(target_url, scans[scan_id], add_log)

        # Step 2: Scanning
        scans[scan_id]["step"] = 1
        await run_scanning(domain, scans[scan_id], add_log)

        # Step 3: Exploitation
        scans[scan_id]["step"] = 2
        await run_exploitation(scans[scan_id], add_log)

        # Step 4: Post-Exploitation
        scans[scan_id]["step"] = 3
        await run_post_exploitation(scans[scan_id], add_log)

        # Step 5: Persistence & Escalation
        scans[scan_id]["step"] = 4
        await run_persistence(scans[scan_id], add_log)

        # Step 6: Reporting
        scans[scan_id]["step"] = 5
        await run_reporting(scans[scan_id], add_log)

    except Exception as e:
        scans[scan_id]["status"] = "failed"
        add_log(f"Critical Error: {str(e)}")

@app.post("/scan", response_model=Dict)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        "id": scan_id,
        "target_url": request.target_url,
        "status": "pending",
        "step": -1,
        "logs": [],
        "vulns": 0,
        "results": {}
    }
    background_tasks.add_task(perform_pentest, scan_id, request.target_url)
    return {"scan_id": scan_id, "message": "Scan started"}

@app.get("/status/{scan_id}", response_model=ScanStatus)
async def get_status(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans[scan_id]

@app.get("/health")
async def health_check():
    return {"status": "healthy"}
