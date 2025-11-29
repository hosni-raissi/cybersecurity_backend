import asyncio
import os
import json
from datetime import datetime
import google.generativeai as genai
from typing import Dict, Any
from sqlalchemy.orm import Session
from utils.db import SessionLocal, engine, Base
from models import ScanResult

# Ensure tables exist (simple migration for demo)
try:
    Base.metadata.create_all(bind=engine)
except Exception as e:
    print(f"Warning: Could not connect to database to create tables. {e}")

async def run_reporting(scan_results: Dict[str, Any], log_callback) -> None:
    """
    Step 6: Reporting
    Generates an AI report using Gemini and saves results to Neon DB.
    """
    log_callback("Generating Final Report with Gemini AI...")
    
    vulns = scan_results.get("vulns", 0)
    open_ports = scan_results["results"].get("open_ports", [])
    headers = scan_results["results"].get("headers", {})
    target_url = scan_results.get("target_url", "Unknown Target")
    
    # 1. Generate AI Report
    ai_report_text = "AI Report generation failed or API key missing."
    gemini_key = os.getenv("GEMINI_API_KEY")
    
    if gemini_key:
        try:
            genai.configure(api_key=gemini_key)
            # Updated model to gemini-2.0-flash based on available models list
            model = genai.GenerativeModel('gemini-2.0-flash')
            
            prompt = f"""
            Act as a Senior Cybersecurity Consultant. Generate a formal Penetration Testing Report for {target_url} based on the following scan data.
            
            Scan Data:
            - Target: {target_url}
            - Open Ports: {', '.join(map(str, open_ports)) if open_ports else 'None detected'}
            - Vulnerabilities Detected: {vulns}
            - Server Headers: {json.dumps(headers)}
            
            The report must follow industry standards (like PTES or OSSTMM) and be formatted clearly for both management and technical teams. Use the following structure:

            # Penetration Testing Report
            **Target:** {target_url}
            **Date:** {datetime.now().strftime("%Y-%m-%d")}

            ## 1. Executive Summary
            (A non-technical overview of the security posture, key risks, and business impact. Suitable for C-level executives.)

            ## 2. Scope & Methodology
            (Briefly describe the scope (External Blackbox) and methodology (OWASP/NIST based).)

            ## 3. Summary of Findings
            (A summary table or list categorizing findings by severity: Critical, High, Medium, Low, Informational. Since you only have a count, estimate the severity based on typical findings for the detected open ports/headers or generic best practices if specific vuln details are missing.)

            ## 4. Technical Findings & Recommendations
            (For each key finding/risk area based on the data:)
            *   **Finding:** [Name of Issue]
            *   **Severity:** [Severity Level]
            *   **Description:** [Technical explanation]
            *   **Business Impact:** [What happens if exploited]
            *   **Remediation:** [Specific technical steps to fix]

            ## 5. Conclusion
            (Final thoughts on the overall security maturity.)

            Do not use markdown code blocks for the whole report, just standard markdown formatting.
            """
            
            response = await model.generate_content_async(prompt)
            ai_report_text = response.text
            log_callback("AI Report generated successfully.")
            
        except Exception as e:
            log_callback(f"Error generating AI report: {str(e)}")
    else:
        log_callback("Skipping AI Report: GEMINI_API_KEY not set.")

    # Add report to results so frontend can retrieve it
    scan_results["results"]["ai_report"] = ai_report_text

    # 2. Save to Neon Database
    log_callback("Saving results to Neon Database...")
    try:
        db: Session = SessionLocal()
        db_scan = ScanResult(
            id=scan_results["id"],
            target_url=target_url,
            status="completed",
            vulns_count=vulns,
            scan_data=scan_results["results"],
            ai_report=ai_report_text
        )
        db.add(db_scan)
        db.commit()
        db.refresh(db_scan)
        db.close()
        log_callback("Results saved to database successfully.")
    except Exception as e:
        log_callback(f"Database Error: {str(e)}")
        # Don't fail the whole scan just because DB save failed in this demo
    
    scan_results["status"] = "completed"
    log_callback("Pentest Completed Successfully.")
    
    await asyncio.sleep(1)
