// Shared audit log (MFA + SSH terminal). Table is created lazily with
// CREATE TABLE IF NOT EXISTS, mirroring the passkey ensureTables pattern.
// Callers must never put codes, secrets or credentials in `detail`.

const initializedDatabases = new WeakSet();

export async function ensureAuditTable(db) {
  if (!db || initializedDatabases.has(db)) return;
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts INTEGER NOT NULL,
      event TEXT NOT NULL,
      detail TEXT
    )
  `).run();
  initializedDatabases.add(db);
}

// Best-effort: an audit write failure must not break the auth flow that
// triggered it, so errors are logged and swallowed. Returns true when the
// row was written.
export async function logAudit(db, event, detail = {}) {
  if (!db || !event) return false;
  try {
    await ensureAuditTable(db);
    await db.prepare('INSERT INTO audit_logs (ts, event, detail) VALUES (?, ?, ?)')
      .bind(Date.now(), String(event), JSON.stringify(detail ?? {}))
      .run();
    return true;
  } catch (e) {
    console.error('audit log failed:', e);
    return false;
  }
}
