import sqlite3
import os

# Check common locations for the database file
DB_PATHS = ["abac.db", "pdp/abac.db", "DB/abac.db"]

def get_db_path():
    for path in DB_PATHS:
        if os.path.exists(path):
            return path
    return "abac.db"

def view_audit_logs():
    db_path = get_db_path()
    if not os.path.exists(db_path):
        print(f"[-] Database not found. Please ensure abac.db is initialized.")
        return

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    
    try:
        cur.execute("""
            SELECT log_id, timestamp, subject_id, resource_id, operation, decision, reason 
            FROM audit_log 
            ORDER BY log_id DESC
        """)
        logs = cur.fetchall()
        
        print(f"\n" + "="*80)
        print(f"{'ABAC SYSTEM AUDIT LOG TRAIL':^80}")
        print("="*80)
        
        if not logs:
            print("No audit logs recorded yet. Run a client script to generate events.")
        
        for log in logs:
            log_id, ts, subject, resource, op, decision, reason = log
            print(f"[{log_id}] Time: {ts}")
            print(f"  Subject : {subject}")
            print(f"  Resource: {resource} ({op})")
            print(f"  Decision: {decision}")
            print(f"  Reason  : {reason}")
            print("-" * 80)
            
    except sqlite3.OperationalError as e:
        print(f"[-] Error querying database (audit_log table may be missing): {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    view_audit_logs()