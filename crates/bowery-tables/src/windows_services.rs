//! `windows_services` table — inventory of installed Windows SCM services.
//!
//! Enumerates Win32 services via `EnumServicesStatusExW` + `QueryServiceConfigW`
//! on Windows (`name`, `display_name`, `state`, `start_type`, `service_type`,
//! `pid`, `binary_path`, `account`). On non-Windows hosts this registers an
//! empty schema so mixed Linux/Windows/macOS `--fanout` queries never fail with
//! `no such table`.

use rusqlite::Connection;
#[cfg(windows)]
use rusqlite::params;

use crate::{BoweryTable, TableError};

const NAME: &str = "windows_services";
const SCHEMA: &str = r"
    CREATE TABLE IF NOT EXISTS windows_services (
        name         TEXT,
        display_name TEXT,
        state        TEXT,
        start_type   TEXT,
        service_type TEXT,
        pid          INTEGER,
        binary_path  TEXT,
        account      TEXT
    );
";

#[derive(Debug)]
pub struct WindowsServicesTable;

impl BoweryTable for WindowsServicesTable {
    fn name(&self) -> &'static str {
        NAME
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(SCHEMA)?;
        #[cfg(not(windows))]
        {
            Ok(())
        }
        #[cfg(windows)]
        {
            let rows = crate::win32::collect_windows_services();
            let mut stmt = conn.prepare(
                "INSERT INTO windows_services
                    (name, display_name, state, start_type, service_type, pid, binary_path, account)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.name,
                    r.display_name,
                    r.state,
                    r.start_type,
                    r.service_type,
                    r.pid,
                    r.binary_path,
                    r.account,
                ])?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_services_registers_cleanly() {
        let conn = Connection::open_in_memory().unwrap();
        WindowsServicesTable.register(&conn).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM windows_services", [], |r| r.get(0))
            .unwrap();
        #[cfg(windows)]
        assert!(
            count > 10,
            "live Windows host must report installed SCM services, got {count}"
        );
        #[cfg(not(windows))]
        assert_eq!(count, 0);
    }
}
