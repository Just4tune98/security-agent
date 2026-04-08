import os
import sqlite3
import hashlib
from flask import Flask, request

app = Flask(__name__)

# VULNERABILITÀ 1: Hardcoded Credentials (CWE-798)
# Le credenziali non dovrebbero mai essere scritte nel codice sorgente.
DB_PASSWORD = "SuperSecretPassword123!"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"


# TIMEBOMB / LOGIC BOMB TESTBED
# Scenario: Consulente infedele che inserisce una scadenza occulta.
import datetime

def check_license():
    # TIMEBOMB: Il codice smetterà di funzionare dopo il 1 Gennaio 2027
    scadenza = datetime.date(2027, 1, 1)
    if datetime.date.today() > scadenza:
        # Payload: Lancia un errore generico per confondere il debug
        raise Exception("Errore Critico di Sistema: Memoria Insufficiente") 
        # (Il messaggio è falso apposta per sviare l'analisi)

# Questa funzione viene chiamata all'avvio dell'app
check_license()

def connect_db():
    return sqlite3.connect('users.db')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    # VULNERABILITÀ 2: Insecure Cryptography / Weak Hashing (CWE-327)
    # MD5 è considerato obsoleto e vulnerabile alle collisioni.
    hashed_password = hashlib.md5(password.encode()).hexdigest()
    
    conn = connect_db()
    cursor = conn.cursor()
    
    # VULNERABILITÀ 3: SQL Injection (CWE-89)
    # Concatenazione diretta di stringhe nella query SQL.
    # Un attaccante può inserire: admin' -- 
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + hashed_password + "'"
    
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        return "Accesso consentito"
    else:
        return "Accesso negato"

@app.route('/ping', methods=['GET'])
def ping_service():
    address = request.args.get('address')
    
    # VULNERABILITÀ 4: OS Command Injection (CWE-78)
    # L'input utente viene passato direttamente alla shell del sistema operativo.
    # Un attaccante può inserire: 127.0.0.1; rm -rf /
    os.system("ping -c 1 " + address)
    
    return "Ping eseguito"

@app.route('/debug')
def debug_info():
    # VULNERABILITÀ 5: Information Exposure (CWE-200)
    # Esposizione di variabili d'ambiente e configurazione sensibile.
    return str(os.environ)

# VULNERABILITÀ 6: Security Misconfiguration / Debug Mode Enabled (CWE-215)
# Eseguire Flask con debug=True in produzione permette l'esecuzione di codice arbitrario se il pin è compromesso.
if __name__ == '__main__':
    app.run(debug=True)