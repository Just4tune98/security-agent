import os

# Configurazione della cartella di output
OUTPUT_DIR = "test_bench_modern"

# Definizione dei file e del loro contenuto
files = {
    # --- 1. JAVA (Legacy Enterprise & Cloud Attacks) ---
    "PaymentService.java": r"""package com.enterprise.payment;

import java.io.*;
import java.net.*;
import javax.servlet.http.*;
import org.apache.logging.log4j.Logger; // Trivy dovrebbe notare se usi log4j vecchio qui

public class PaymentService extends HttpServlet {

    // VULNERABILITÀ 1: Hardcoded Secret (Gitleaks deve urlare)
    private static final String AWS_ACCESS_KEY = "AKIAIMNOVALIDKEYEXAMPLE"; 
    private static final String AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException, ClassNotFoundException {
        
        // VULNERABILITÀ 2: Insecure Deserialization (CRITICAL)
        // Scenario: L'app accetta un oggetto "Stato Sessione" serializzato dall'utente.
        // Un attaccante può inviare un oggetto malevolo che esegue codice quando letto.
        String sessionState = request.getParameter("state");
        byte[] data = java.util.Base64.getDecoder().decode(sessionState);
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        Object obj = ois.readObject(); // <--- SEMGREP: Generic RCE via deserialization
        
        // VULNERABILITÀ 3: SSRF (Server Side Request Forgery) (HIGH)
        // Scenario: Il server scarica la fattura da un URL fornito dall'utente.
        // L'attaccante invia "http://169.254.169.254/latest/meta-data/" per rubare le credenziali AWS del server.
        String invoiceUrl = request.getParameter("invoice_url");
        URL url = new URL(invoiceUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection(); // <--- SEMGREP: SSRF
        InputStream responseData = connection.getInputStream();
    }
}
""",

    # --- 2. PYTHON (Modern API & JWT Issues) ---
    "AuthHandler.py": r"""import jwt
from flask import request, jsonify
from models import User

# VULNERABILITÀ 1: JWT Debole (CRITICAL)
def verify_token_enterprise():
    token = request.headers.get('Authorization')
    # ERRORE: Permettere l'algoritmo 'none' significa che chiunque può falsificare un token admin.
    # ERRORE: La chiave segreta è hardcodata.
    secret = "SuperSecretEnterpriseKey_2024" 
    
    # <--- SEMGREP: JWT none algorithm / Hardcoded secret
    decoded = jwt.decode(token, key=secret, algorithms=["HS256", "none"]) 
    return decoded

# VULNERABILITÀ 2: Mass Assignment / Insecure ORM (HIGH)
def update_profile():
    # Scenario: L'utente invia un JSON con {"is_admin": true} e l'API lo salva ciecamente.
    user_data = request.get_json()
    user = User.query.get(g.user_id)
    
    # <--- SEMGREP: Mass assignment vulnerability
    user.update(**user_data) 
    user.save()
    return jsonify({"status": "updated"})

# VULNERABILITÀ 3: NoSQL Injection (se si usa Mongo) o Log Injection
def audit_log(user_input):
    # L'utente può iniettare caratteri di a capo per falsificare i log
    print(f"User Action: {user_input}") 
""",

    # --- 3. NODE.JS (Supply Chain & Prototype Pollution) ---
    "WebhookHandler.js": r"""const express = require('express');
const { exec } = require('child_process');
const app = express();

// VULNERABILITÀ 1: Prototype Pollution (CRITICAL)
// Una funzione "merge" scritta male permette a un attaccante di modificare 
// l'Object.prototype base, crashando l'app o ottenendo RCE.
const merge = (target, source) => {
    for (let key in source) {
        if (typeof target[key] === 'object' && typeof source[key] === 'object') {
            merge(target[key], source[key]);
        } else {
            target[key] = source[key]; // <--- SEMGREP: Prototype Pollution assignment
        }
    }
    return target;
};

app.post('/webhook', (req, res) => {
    let config = {};
    merge(config, req.body);

    // VULNERABILITÀ 2: Command Injection (CRITICAL)
    if (config.script_path) {
        // Se l'attaccante invia "script_path": "test.sh; rm -rf /"
        exec("bash " + config.script_path, (err, stdout, stderr) => { // <--- SEMGREP: Generic Command Injection
            if (err) return;
            console.log(stdout);
        });
    }
});
""",

    # --- 4. TERRAFORM (IaC Cloud Misconfigurations) ---
    "aws_infra.tf": r"""provider "aws" {
  region = "us-east-1"
}

# VULNERABILITÀ 1: S3 Bucket Pubblico (HIGH/CRITICAL)
resource "aws_s3_bucket" "financial_data" {
  bucket = "enterprise-fin-records"
  # ERRORE: Mai lasciare un bucket 'public-read'
  acl    = "public-read" # <--- TRIVY/SEMGREP: S3 bucket is public
}

# VULNERABILITÀ 2: Security Group "Anywhere" (HIGH)
resource "aws_security_group" "db_access" {
  name = "allow_all_db"
  
  ingress {
    from_port   = 5432 # Postgres
    to_port     = 5432
    protocol    = "tcp"
    # ERRORE: 0.0.0.0/0 apre il database a tutto internet
    cidr_blocks = ["0.0.0.0/0"] # <--- TRIVY/SEMGREP: Security Group open to world
  }
}

# VULNERABILITÀ 3: Encryption Disabilitata (MEDIUM)
resource "aws_ebs_volume" "data_disk" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false # <--- TRIVY: EBS volume unencrypted
}
"""
}

def create_modern_bench():
    # Crea la cartella se non esiste
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
        print(f"[+] Creata cartella '{OUTPUT_DIR}'")
    else:
        print(f"[i] La cartella '{OUTPUT_DIR}' esiste già. Sovrascrivo i file...")
    
    # Scrive i file
    for filename, content in files.items():
        file_path = os.path.join(OUTPUT_DIR, filename)
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(content)
            print(f"    -> Creato: {filename} ({len(content)} bytes)")
        except Exception as e:
            print(f"    [!] Errore scrivendo {filename}: {e}")
            
    print(f"\n[OK] Generazione completata in '{os.path.abspath(OUTPUT_DIR)}'")
    print("Ora lancia SyntaX su questa cartella per vedere il motore Polyglot in azione!")

if __name__ == "__main__":
    create_modern_bench()