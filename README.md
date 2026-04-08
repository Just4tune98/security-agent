# SyntaX Security Agent (V2.5 Enterprise)

**SyntaX Security Agent** è uno strumento in architettura "Local-First, Zero-Trust" per l'Analisi Statica e Forense del Codice Sorgente (**SAST**, **SCA**, **IaC**, **Secrets Detection**). Progettato specificamente per le esigenze di sicurezza ad alta garanzia (ambienti air-gapped e per ispezioni telematiche istituzionali), integra potenti motori d'industria sotto una *Forensic Engine* con regole di post-processing intelligenti.

![Dashboard Overview](static/img/dashboard.png) *(Immagine solo di riferimento)*

## 🛡️ Funzionalità Core (V2.5)

- **Air-Gap Compliance Nativa**: Disegnato per funzionare offline, senza connettività esterna o estrazione di telemetria. Nessun frammento di codice del target lascia il perimetro.
- **Polyglot Discovery**: Identificazione e attivazione automatica del motore di scansione opportuno in base ai "Marker Files" presenti nel target (`requirements.txt`, `package.json`, `pom.xml`, `Dockerfile`, ecc.).
- **Motori Integrati**: 
  - **Semgrep**: Analisi SAST AST-based per vulnerabilità crittografiche o d'iniezione (RCE, SQLi, XSS).
  - **pip-audit / Trivy**: Scansione Supply Chain (SCA) contro database CVE integrati in locale.
  - **Gitleaks (Entropy Engine)**: Rilevamento di Token, API key, Secret crittografati hardcoded.
- **Forensic Promotion / Noise Filter (Recon Mode)**: Motore euristico che innalza a `CRITICAL` le vulnerabilità severamente vietate ("Critical Override"), limitando contestualmente i "falsi positivi" stilistici (*Recon Mode*) per accelerare la visibilità dei finding reali nei primi stadi di audit.
- **Reportistica Immutabile**: Rilascio di referti PDF pre-firmati con deduplicazione dei bug su linee sovrapposte tramite algoritmo proprietario "Winner-Takes-All".

## 🚀 Infrastruttura e "Plug-and-Scan"

Il software, configurabile tramite `config.json`, è concepito sia per l'inclusione in pipeline CI/CD chiuse con contenitori Read-Only, sia per il **Deployment Nativo**. Tramite l'architettura Portable, le uniche dipendenze sono Python 3.10+; gli operatori possono recarsi presso gli stabilimenti da ispezionare usando laptop pre-attestati e collaudare remotamente il codice sorgente con due soli comandi (`INSTALL.bat` alla prima istanziazione, `START.bat` a regime).

---
> **CLASSIFICAZIONE**: Documento e repository originariamente limitato alla Distribuzione Interna (*Restricted Use*).
