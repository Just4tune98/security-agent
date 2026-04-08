import os

OUTPUT_DIR = "test_bench_trivy"

# Dizionario dei file da creare. 
# Ogni file contiene dipendenze reali vecchie e vulnerabili per testare la SCA di Trivy.
files = {
    # --- 1. JAVA (Il test definitivo: Log4Shell) ---
    # Trivy deve leggere il pom.xml e urlare "CVE-2021-44228"
    "java_project/pom.xml": """
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>vulnerable-app</artifactId>
  <version>1.0-SNAPSHOT</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.apache.struts</groupId>
      <artifactId>struts2-core</artifactId>
      <version>2.5.10</version>
    </dependency>
  </dependencies>
</project>
""",

    # --- 2. NODE.JS / JAVASCRIPT ---
    # Trivy deve leggere package.json e trovare Lodash e Express vecchi
    "node_project/package.json": """
{
  "name": "vulnerable-node-app",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.11", 
    "express": "4.16.0",
    "axios": "0.18.0"
  }
}
""",
    # A volte Trivy richiede il lockfile per essere più preciso, creiamo anche quello finto
    "node_project/package-lock.json": """
{
  "name": "vulnerable-node-app",
  "version": "1.0.0",
  "lockfileVersion": 1,
  "dependencies": {
    "lodash": { "version": "4.17.11" },
    "express": { "version": "4.16.0" },
    "axios": { "version": "0.18.0" }
  }
}
""",

    # --- 3. PYTHON (SCA Classica) ---
    # Qui Trivy o Pip-Audit dovrebbero scattare
    "python_project/requirements.txt": """
Django==2.0.1
requests==2.19.1
flask==0.12
pillow==5.0.0
""",

    # --- 4. GO (GOLANG) ---
    # Libreria 'gin' versione vecchia
    "go_project/go.mod": """
module example.com/vulnerable-go

go 1.16

require (
	github.com/gin-gonic/gin v1.6.0
	gopkg.in/yaml.v2 v2.2.8
)
""",

    # --- 5. RUST (Opzionale, ma Trivy lo supporta) ---
    "rust_project/Cargo.lock": """
[[package]]
name = "openssl"
version = "0.10.30"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
}

def create_trivy_bench():
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
        print(f"[+] Creata cartella '{OUTPUT_DIR}'")
    
    for path, content in files.items():
        full_path = os.path.join(OUTPUT_DIR, path)
        # Assicuriamoci che le sottocartelle esistano
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        
        with open(full_path, "w", encoding="utf-8") as f:
            f.write(content.strip())
        print(f"    -> Creato: {path}")
    
    print(f"\n[OK] Generati file di test SCA in '{os.path.abspath(OUTPUT_DIR)}'")
    print("Ora lancia SyntaX su questa cartella e controlla se vede le CVE di Java, Node e Go!")

if __name__ == "__main__":
    create_trivy_bench()