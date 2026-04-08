from mcp.server.fastmcp import FastMCP
from scanner import SecurityScanner
import json

# Inizializza il server MCP
mcp = FastMCP("SecurityScanner")
scanner = SecurityScanner()

@mcp.tool()
def scan_code_security(percorso_cartella: str) -> str:
    """
    Esegue una scansione di sicurezza statica (SAST) sul codice nella cartella specificata
    utilizzando Semgrep. Cerca vulnerabilità come SQL Injection, XSS, e secrets hardcoded.
    """
    # Usa il modulo scanner condiviso
    result = scanner.scan_directory(percorso_cartella)
    
    if "error" in result and not result.get("success"):
        return f"Errore nell'esecuzione: {result['error']}"

    findings = result.get("findings", [])
    
    if not findings:
        return "Nessuna vulnerabilità critica trovata. Ottimo lavoro!"

    # Creiamo un riassunto leggibile per l'AI
    report = f"Ho trovato {len(findings)} potenziali problemi:\n"
    for item in findings:
        path = item['path']
        line = item['start']['line']
        msg = item['extra']['message']
        severity = item['extra']['severity']
        report += f"- [{severity}] {path} (riga {line}): {msg}\n"

    return report

# Avvia il server
if __name__ == "__main__":
    mcp.run()
