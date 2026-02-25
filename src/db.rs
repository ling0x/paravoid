use redb::{Database as RedbDatabase, TableDefinition};
use crate::{
    error::AppError,
    models::SecretRecord,
};

/// redb table: secret_id (str) -> JSON-serialized SecretRecord (str)
pub const SECRETS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("secrets");

pub struct Database {
    inner: RedbDatabase,
}

impl Database {
    pub fn open(path: &str) -> Result<Self, AppError> {
        let db = RedbDatabase::create(path)?;
        // Ensure the table exists
        let write_txn = db.begin_write()?;
        {
            write_txn.open_table(SECRETS_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self { inner: db })
    }

    /// Insert a new secret record. Errors if `id` already exists.
    pub fn insert(&self, id: &str, record: &SecretRecord) -> Result<(), AppError> {
        let serialized = serde_json::to_string(record)?;
        let write_txn = self.inner.begin_write()?;
        {
            let mut table = write_txn.open_table(SECRETS_TABLE)?;
            table.insert(id, serialized.as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Read and **atomically delete** a secret by ID.
    /// Returns None if the ID does not exist.
    pub fn take(&self, id: &str) -> Result<Option<SecretRecord>, AppError> {
        let write_txn = self.inner.begin_write()?;
        let record = {
            let mut table = write_txn.open_table(SECRETS_TABLE)?;
            let value = table.remove(id)?;
            value.and_then(|v| serde_json::from_str::<SecretRecord>(v.value()).ok())
        };
        write_txn.commit()?;
        Ok(record)
    }

    /// Peek at a secret without consuming it (used for metadata endpoints).
    pub fn peek(&self, id: &str) -> Result<Option<SecretRecord>, AppError> {
        let read_txn = self.inner.begin_read()?;
        let table = read_txn.open_table(SECRETS_TABLE)?;
        let value = table.get(id)?;
        Ok(value.and_then(|v| serde_json::from_str::<SecretRecord>(v.value()).ok()))
    }
}
