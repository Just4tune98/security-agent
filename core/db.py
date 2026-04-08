import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional

DB_PATH = "security_agent.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            target TEXT,
            stats TEXT,
            findings TEXT,
            status TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_scan(target: str, findings: List[Dict], stats: Dict, status: str = "COMPLETED") -> int:
    conn = get_db()
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute('''
        INSERT INTO scans (timestamp, target, stats, findings, status)
        VALUES (?, ?, ?, ?, ?)
    ''', (timestamp, target, json.dumps(stats), json.dumps(findings), status))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def get_history(limit: int = 10, offset: int = 0) -> List[Dict]:
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id, timestamp, target, stats, status FROM scans ORDER BY id DESC LIMIT ? OFFSET ?', (limit, offset))
    rows = c.fetchall()
    history = []
    for row in rows:
        stats = json.loads(row['stats']) if row['stats'] else {}
        history.append({
            "id": row['id'],
            "timestamp": row['timestamp'],
            "target": row['target'],
            "stats": stats,
            "status": row['status']
        })
    conn.close()
    return history

def get_total_scans() -> int:
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM scans')
    count = c.fetchone()[0]
    conn.close()
    return count

def clear_history() -> bool:
    conn = get_db()
    c = conn.cursor()
    c.execute('DELETE FROM scans')
    conn.commit()
    conn.close()
    return True

def get_scan(scan_id: int) -> Optional[Dict]:
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
    row = c.fetchone()
    conn.close()
    if row:
        return {
            "id": row['id'],
            "timestamp": row['timestamp'],
            "target": row['target'],
            "stats": json.loads(row['stats']),
            "findings": json.loads(row['findings']),
            "status": row['status']
        }
    return None

def delete_scan(scan_id: int) -> bool:
    conn = get_db()
    c = conn.cursor()
    c.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
    deleted = c.rowcount > 0
    conn.commit()
    conn.close()
    return deleted

def delete_scans(scan_ids: List[int]) -> int:
    conn = get_db()
    c = conn.cursor()
    # Safe parameter substitution for list
    placeholders = ','.join('?' * len(scan_ids))
    sql = f'DELETE FROM scans WHERE id IN ({placeholders})'
    c.execute(sql, scan_ids)
    deleted_count = c.rowcount
    conn.commit()
    conn.commit()
    conn.close()
    return deleted_count

def get_dashboard_stats() -> Dict[str, int]:
    conn = get_db()
    c = conn.cursor()
    
    # 1. Scans Today
    today_str = datetime.now().strftime("%Y-%m-%d")
    c.execute("SELECT COUNT(*) FROM scans WHERE timestamp LIKE ?", (f"{today_str}%",))
    scans_today = c.fetchone()[0]
    
    # 2. Total Vulnerabilities (All Time)
    # We fetch all stats JSONs and sum them up in Python for reliability
    c.execute("SELECT stats FROM scans")
    rows = c.fetchall()
    total_vulns = 0
    
    for row in rows:
        if row['stats']:
            try:
                s = json.loads(row['stats'])
                # Sum all values in the stats dict (assuming they are all counts)
                # stats usually keys: sast_count, sca_count, etc.
                total_vulns += sum(v for v in s.values() if isinstance(v, (int, float)))
            except:
                pass
                
    conn.close()
    
    return {
        "scans_today": scans_today,
        "vulns_total": total_vulns
    }
