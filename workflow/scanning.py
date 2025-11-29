import nmap
import asyncio
from typing import Dict, Any

async def run_scanning(domain: str, scan_results: Dict[str, Any], log_callback) -> None:
    """
    Step 2: Scanning
    Uses Nmap to find open ports.
    """
    log_callback("Starting Nmap Scan...")
    
    try:
        nm = nmap.PortScanner()
        # Quick scan of top ports to keep it fast for the demo
        # -F: Fast mode - Scan fewer ports than the default scan
        # -T4: Aggressive timing template
        nm.scan(domain, arguments='-F -T4') 
        
        open_ports = []
        if domain in nm.all_hosts():
            for proto in nm[domain].all_protocols():
                ports = nm[domain][proto].keys()
                for port in ports:
                    state = nm[domain][proto][port]['state']
                    if state == 'open':
                        open_ports.append(port)
                        log_callback(f"Found open port: {port}/{proto}")
        else:
            log_callback("Nmap could not resolve the host or found no ports.")
            
        scan_results["results"]["open_ports"] = open_ports
        
    except Exception as e:
        log_callback(f"Scanning error: {str(e)}")
        
    await asyncio.sleep(2)
