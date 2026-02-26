import requests #type:ignore
import json 
from rich.console import Console #type:ignore
console = Console()
import argparse
from typing import Dict, List, Optional, Any

def format_for_display(cve_info) -> str:
    """Format CVE info as readable text"""
    cve = cve_info['cve_id']
    url = f"https://nvd.nist.gov/vuln/detail/{cve}"
    output = []
    
    output.append(f"CVE ID: {cve_info['cve_id']}")
    output.append(f"Status: {cve_info['status']}")
    output.append(f"Published: {cve_info['published']}")
    output.append(f"Last Modified: {cve_info['last_modified']}")
    
    output.append("CVSS Score:")
    output.append(f"  Score: {cve_info['cvss']['score']}")
    output.append(f"  Severity: {cve_info['cvss']['severity']}")
    output.append(f"  Vector: {cve_info['cvss']['vector']}")
    output.append("")
    
    output.append("Description:")
    output.append(f"{cve_info['description']}")
    output.append(url)
    
    if cve_info['affected_products']:
        output.append("Affected Products:")
        for product in cve_info['affected_products'][:5]:  # Limit to 5
            output.append(f"  - {product['cpe']}")
        output.append("")
    
    if cve_info['references']:
        output.append("\n References:\n")
        for ref in cve_info['references'][:5]:  # Limit to 5
            # Filter out img.shields URLs
            if 'img.shields' not in ref['url']:
                output.append(f"  - {ref['url']}")
        output.append("")
    
    return "\n".join(output)

class NvdDB2():
    
    def __init__(self):
        pass
    @staticmethod
    def fetch_poc(cve: str) -> None:
        try:
            cve = cve.upper()
            if not cve.startswith("CVE-"):
                cve = f"CVE-{cve}"
            
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
            r = requests.get(url, timeout=10)
            
            if r.status_code == 200:
                console.print(f"[bold green]NVDB URL found for {cve}[/bold green]")
                data = r.json()
                
                if not data.get("vulnerabilities"):
                    console.print("[bold yellow]No vulnerability data available[/bold yellow]")
                    return
                
                cve_data = data["vulnerabilities"][0]["cve"]
                
                # Extract description
                description = ""
                for desc in cve_data.get("descriptions", []):
                    if desc.get("lang") == "en":
                        description = desc.get("value", "")
                        break
                
                # Extract CVSS score
                cvss_score = None
                cvss_severity = None
                cvss_vector = None
                
                metrics = cve_data.get("metrics", {})
                if "cvssMetricV31" in metrics:
                    cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_severity = cvss_data.get("baseSeverity")
                    cvss_vector = cvss_data.get("vectorString")
                elif "cvssMetricV2" in metrics:
                    cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_severity = cvss_data.get("baseSeverity", "UNKNOWN")
                    cvss_vector = cvss_data.get("vectorString")
                
                # Extract references
                references = []
                for ref in cve_data.get("references", []):
                    references.append({
                        "url": ref.get("url"),
                        "source": ref.get("source"),
                        "tags": ref.get("tags", [])
                    })
                
                # Format and display the results
                cve_info = {
                    "cve_id": cve,
                    "status": cve_data.get("status", "UNKNOWN"),
                    "published": cve_data.get("published"),
                    "last_modified": cve_data.get("lastModified"),
                    "description": description,
                    "cvss": {
                        "score": cvss_score,
                        "severity": cvss_severity,
                        "vector": cvss_vector
                    },
                    "references": references,
                    "affected_products": []
                }
                
                console.print(format_for_display(cve_info))
                
            elif r.status_code == 404:
                console.print(f"[red]Nothing found for {cve}[/red]")
            else:
                console.print(f"[red]Error fetching {cve}[/red]")
                
        except Exception as e:
            console.print(f"[red]Error processing {cve}: {str(e)}[/red]")

# --------------------------------------------------------------------------- #
# 2️⃣  Batch logic – read CVEs from a file
# --------------------------------------------------------------------------- #
    def batch_from_file(path: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                cve = line.strip()
                if not cve:
                    continue
                NvdDB2.fetch_poc(cve)

# --------------------------------------------------------------------------- #
# 3️⃣  CLI
# --------------------------------------------------------------------------- #
def main() -> None:
    parser = argparse.ArgumentParser(description="Find NVDB CVE POCs")
    parser.add_argument(
        "-f", "--file", metavar="FILE",
        help="Read a list of CVEs (one per line) from FILE")
    
    parser.add_argument(
        "-s", "--single", metavar="CVE",
        help="Search a single CVE ID")
    
    args = parser.parse_args()

    if args.file:
        NvdDB2.batch_from_file(args.file)
    elif args.single:
        NvdDB2.fetch_poc(args.single)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
