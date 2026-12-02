//! Checked unsigned domain values at SQLite's signed INTEGER boundary.
//! Wire counters remain unsigned; invalid persisted negatives and overflowing
//! writes return database conversion errors instead of wrapping or truncating.

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlU64(pub u64);

impl ToSql for SqlU64 {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        i64::try_from(self.0)
            .map(ToSqlOutput::from)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }
}

impl FromSql for SqlU64 {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let value = value.as_i64()?;
        u64::try_from(value)
            .map(Self)
            .map_err(|_| FromSqlError::OutOfRange(value))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlUsize(pub usize);

impl ToSql for SqlUsize {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        i64::try_from(self.0)
            .map(ToSqlOutput::from)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params, Connection};

    #[test]
    fn unsigned_counters_preserve_values_and_reject_invalid_database_boundaries() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE counters(value INTEGER)")
            .unwrap();
        for expected in [0, i64::MAX as u64] {
            db.execute("INSERT INTO counters VALUES (?1)", [SqlU64(expected)])
                .unwrap();
            let observed: SqlU64 = db
                .query_row(
                    "SELECT value FROM counters ORDER BY rowid DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(observed.0, expected);
        }
        assert!(matches!(
            db.execute("INSERT INTO counters VALUES (?1)", [SqlU64(u64::MAX)]),
            Err(rusqlite::Error::ToSqlConversionFailure(_))
        ));
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM counters", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
        let negative = db.query_row("SELECT -1", [], |row| row.get::<_, SqlU64>(0));
        assert!(matches!(
            negative,
            Err(rusqlite::Error::IntegralValueOutOfRange(0, -1))
        ));
        let absent: Option<SqlU64> = db.query_row("SELECT NULL", [], |row| row.get(0)).unwrap();
        assert_eq!(absent, None);
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM (SELECT value FROM counters LIMIT ?1)",
                params![SqlUsize(1)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
}
