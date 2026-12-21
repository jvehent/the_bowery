//! `registry_autoruns` table — Windows Registry persistence entries.
//!
//! Reads standard logon and startup persistence locations (`Run`, `RunOnce`,
//! `Policies\Explorer\Run`, `WOW6432Node\...\Run`, and `Winlogon` `Shell` /
//! `Userinit`) across `HKLM` and `HKCU`. Registers an empty schema on
//! non-Windows hosts so fleet `--fanout` queries run uniformly.

use rusqlite::Connection;
#[cfg(windows)]
use rusqlite::params;

use crate::{BoweryTable, TableError};

const NAME: &str = "registry_autoruns";
const SCHEMA: &str = r"
    CREATE TABLE IF NOT EXISTS registry_autoruns (
        hive     TEXT,
        key_path TEXT,
        name     TEXT,
        command  TEXT
    );
";

#[derive(Debug)]
pub struct RegistryAutorunsTable;

impl BoweryTable for RegistryAutorunsTable {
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
            let rows = crate::win32::collect_registry_autoruns();
            let mut stmt = conn.prepare(
                "INSERT INTO registry_autoruns (hive, key_path, name, command)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for r in rows {
                stmt.execute(params![r.hive, r.key_path, r.name, r.command])?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_autoruns_registers_cleanly() {
        let conn = Connection::open_in_memory().unwrap();
        RegistryAutorunsTable.register(&conn).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM registry_autoruns", [], |r| r.get(0))
            .unwrap();
        #[cfg(windows)]
        assert!(
            count >= 1,
            "live Windows host must report at least Winlogon Shell/Userinit entries, got {count}"
        );
        #[cfg(not(windows))]
        assert_eq!(count, 0);
    }
}
