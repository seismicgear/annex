//! Identity Registry.
//!
//! Handles high-level identity registration: inserting into `vrp_identities`
//! and updating the Merkle tree atomically.

use crate::zk::fr_to_canonical_hex;
use crate::{IdentityError, MerkleTree, RoleCode};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

/// VRP Topic definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VrpTopic {
    /// The unique topic identifier (e.g., "annex:server:v1").
    pub topic: String,
    /// Human-readable description.
    pub description: String,
}

/// VRP Role definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VrpRoleEntry {
    /// The numeric role code.
    pub role_code: u8,
    /// The string label (e.g., "HUMAN").
    pub label: String,
}

/// Result of a successful registration.
#[derive(Debug)]
pub struct RegistrationResult {
    /// The unique ID in the `vrp_identities` table (not the leaf index).
    pub identity_id: i64,
    /// The Merkle tree leaf index assigned to this identity.
    pub leaf_index: usize,
    /// The updated Merkle root (hex string).
    pub root_hex: String,
    /// Merkle path elements (hex strings) for the proof.
    pub path_elements: Vec<String>,
    /// Merkle path indices (0 or 1).
    pub path_indices: Vec<u8>,
}

/// Registers a new identity commitment.
///
/// 1. Checks if the commitment is already registered in `vrp_identities`.
/// 2. Inserts the new identity into `vrp_identities`.
/// 3. Inserts the commitment into the Merkle tree.
/// 4. Persists the tree update to `vrp_leaves` and `vrp_roots`.
/// 5. Returns the Merkle path and new root.
///
/// All database operations are wrapped in a transaction.
///
/// # Errors
///
/// Returns [`IdentityError::InvalidCommitmentFormat`] if commitment is invalid hex.
/// Returns [`IdentityError::DuplicateCommitment`] if commitment already exists.
/// Returns [`IdentityError::TreeFull`] if the tree is full.
/// Returns [`IdentityError::DatabaseError`] if SQL fails.
pub fn register_identity(
    tree: &mut MerkleTree,
    conn: &mut Connection,
    commitment_hex: &str,
    role: RoleCode,
    node_id: i64,
) -> Result<RegistrationResult, IdentityError> {
    register_identity_with_commit(tree, conn, commitment_hex, role, node_id, |_| Ok::<(), IdentityError>(()))
        .map_err(|error| match error {
            RegistrationCommitError::Identity(error) | RegistrationCommitError::BeforeCommit(error) => error,
        })
}

/// Distinguishes registry failures from the caller's final publication gate.
#[derive(Debug)]
pub enum RegistrationCommitError<E> {
    Identity(IdentityError),
    BeforeCommit(E),
}

impl<E> From<IdentityError> for RegistrationCommitError<E> {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

/// Runs the caller's event/authorization writes in the same transaction as
/// the new identity and Merkle root. Failure leaves the in-memory tree intact.
/// The callback is not invoked for a duplicate commitment.
pub fn register_identity_with_commit<E>(
    tree: &mut MerkleTree,
    conn: &mut Connection,
    commitment_hex: &str,
    role: RoleCode,
    node_id: i64,
    before_commit: impl FnOnce(&Connection) -> Result<(), E>,
) -> Result<RegistrationResult, RegistrationCommitError<E>> {
    // Validate format
    if commitment_hex.len() != 64 || !commitment_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(IdentityError::InvalidCommitmentFormat.into());
    }

    // Normalize to lowercase to prevent case-mismatch bugs when the same
    // commitment is later used for nullifier derivation (which requires lowercase).
    let commitment_hex = commitment_hex.to_ascii_lowercase();
    let commitment_hex = commitment_hex.as_str();

    // Convert commitment to Fr leaf with reduction validation
    let leaf_bytes = hex::decode(commitment_hex).map_err(|_| IdentityError::InvalidHex)?;
    let leaf = Fr::from_be_bytes_mod_order(&leaf_bytes);
    // Verify the value was not silently reduced modulo the field order
    let roundtrip = leaf.into_bigint().to_bytes_be();
    let mut padded = vec![0u8; 32usize.saturating_sub(leaf_bytes.len())];
    padded.extend_from_slice(&leaf_bytes);
    if padded.len() > 32 || padded != roundtrip {
        return Err(IdentityError::InvalidHex.into());
    }

    // 1. Preview Merkle Tree changes (Read-Only)
    // This calculates the new root and updates without modifying the tree.
    let (leaf_index, new_root, updates) = tree.preview_insert(leaf)?;

    // Start transaction
    // IMMEDIATE. Every write transaction in this codebase takes the
    // RESERVED lock at BEGIN: a DEFERRED one reads a WAL snapshot first
    // and then has to upgrade, and if another connection committed in
    // between SQLite answers SQLITE_BUSY_SNAPSHOT immediately — the busy
    // handler is never called, so `busy_timeout` cannot help. That is
    // what made message sends fail intermittently with "database is
    // locked"; see `ws_send_immediate_tx.rs`.
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(IdentityError::DatabaseError)?;

    // 2. Check & Insert into vrp_identities
    // We try to insert directly. If it fails due to UNIQUE constraint, it's a duplicate.
    let identity_id = match tx.execute(
        "INSERT INTO vrp_identities (commitment_hex, role_code, node_id) VALUES (?1, ?2, ?3)",
        params![commitment_hex, role.as_u8(), node_id],
    ) {
        Ok(_) => tx.last_insert_rowid(),
        Err(rusqlite::Error::SqliteFailure(err, _)) => {
            if err.code == rusqlite::ErrorCode::ConstraintViolation {
                return Err(IdentityError::DuplicateCommitment(format!(
                    "commitment '{commitment_hex}' already registered"
                )).into());
            }
            return Err(IdentityError::DatabaseError(
                rusqlite::Error::SqliteFailure(err, None),
            ).into());
        }
        Err(e) => return Err(IdentityError::DatabaseError(e).into()),
    };

    // 3. Persist Merkle Tree update (In Transaction). The `updates` slice
    //    carries the (level, index) -> hash assignments along the leaf's
    //    Merkle path so `persist_leaf_and_root` can write only the
    //    touched nodes into `vrp_merkle_nodes` instead of reserialising
    //    the whole tree.
    tree.persist_leaf_and_root(&tx, leaf_index, leaf, new_root, &updates)?;

    before_commit(&tx).map_err(RegistrationCommitError::BeforeCommit)?;

    // 4. Commit Transaction
    tx.commit().map_err(IdentityError::DatabaseError)?;

    // 5. Apply updates to In-Memory Tree
    // Only done if transaction succeeds.
    tree.apply_updates(leaf_index + 1, updates);

    // 5. Generate Proof (Read-only)
    let (path_elements_fr, path_indices) = tree.get_proof(leaf_index)?;

    let path_elements = path_elements_fr
        .into_iter()
        .map(fr_to_canonical_hex)
        .collect();

    let root_hex = fr_to_canonical_hex(new_root);

    Ok(RegistrationResult {
        identity_id,
        leaf_index,
        root_hex,
        path_elements,
        path_indices,
    })
}

/// Retrieves the Merkle path for an existing commitment.
///
/// 1. Lookups the leaf index in `vrp_leaves` using the commitment hex.
/// 2. Calls `tree.get_proof(leaf_index)` to generate the path.
///
/// # Errors
///
/// Returns [`IdentityError::CommitmentNotFound`] if the commitment does not exist.
/// Returns [`IdentityError::DatabaseError`] if SQL fails.
pub fn get_path_for_commitment(
    tree: &MerkleTree,
    conn: &Connection,
    commitment_hex: &str,
) -> Result<(usize, String, Vec<String>, Vec<u8>), IdentityError> {
    let leaf_index: Option<i64> = conn
        .query_row(
            "SELECT leaf_index FROM vrp_leaves WHERE commitment_hex = ?1",
            params![commitment_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(IdentityError::DatabaseError)?;

    let leaf_index = match leaf_index {
        Some(idx) => usize::try_from(idx).map_err(|_| {
            IdentityError::DatabaseError(rusqlite::Error::IntegralValueOutOfRange(0, idx))
        })?,
        None => {
            return Err(IdentityError::CommitmentNotFound(
                commitment_hex.to_string(),
            ))
        }
    };

    let (path_elements_fr, path_indices) = tree.get_proof(leaf_index)?;

    let path_elements = path_elements_fr
        .into_iter()
        .map(fr_to_canonical_hex)
        .collect();

    let root_hex = fr_to_canonical_hex(tree.root());

    Ok((leaf_index, root_hex, path_elements, path_indices))
}

/// Retrieves all registered VRP topics.
pub fn get_all_topics(conn: &Connection) -> Result<Vec<VrpTopic>, IdentityError> {
    let mut stmt = conn
        .prepare("SELECT topic, description FROM vrp_topics ORDER BY created_at ASC")
        .map_err(IdentityError::DatabaseError)?;

    let topics = stmt
        .query_map([], |row| {
            Ok(VrpTopic {
                topic: row.get(0)?,
                description: row.get(1)?,
            })
        })
        .map_err(IdentityError::DatabaseError)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(IdentityError::DatabaseError)?;

    Ok(topics)
}

/// Retrieves all registered VRP roles.
pub fn get_all_roles(conn: &Connection) -> Result<Vec<VrpRoleEntry>, IdentityError> {
    let mut stmt = conn
        .prepare("SELECT role_code, label FROM vrp_roles ORDER BY role_code ASC")
        .map_err(IdentityError::DatabaseError)?;

    let roles = stmt
        .query_map([], |row| {
            Ok(VrpRoleEntry {
                role_code: row.get(0)?,
                label: row.get(1)?,
            })
        })
        .map_err(IdentityError::DatabaseError)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(IdentityError::DatabaseError)?;

    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use annex_db::run_migrations;

    #[test]
    fn test_register_identity_success() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        let mut tree = MerkleTree::new(5).unwrap();
        let commitment = "0000000000000000000000000000000000000000000000000000000000000001";

        let result = register_identity(&mut tree, &mut conn, commitment, RoleCode::Human, 100)
            .expect("registration should succeed");

        assert_eq!(result.leaf_index, 0);
        assert_eq!(result.path_indices.len(), 5);
        assert_eq!(result.path_indices, vec![0, 0, 0, 0, 0]); // First leaf path is all left

        // Verify it's in DB
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM vrp_identities WHERE commitment_hex = ?1)",
                params![commitment],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exists);

        let (index, root, elements, indices) =
            get_path_for_commitment(&tree, &conn, commitment).unwrap();
        assert_eq!(index, result.leaf_index);
        assert_eq!(root, result.root_hex);
        assert_eq!(elements, result.path_elements);
        assert_eq!(indices, result.path_indices);
    }

    #[test]
    fn persisted_negative_leaf_index_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();
        let tree = MerkleTree::new(5).unwrap();
        let commitment = "0000000000000000000000000000000000000000000000000000000000000001";
        conn.execute(
            "INSERT INTO vrp_leaves (leaf_index, commitment_hex) VALUES (?1, ?2)",
            params![-1_i64, commitment],
        )
        .unwrap();

        assert!(matches!(
            get_path_for_commitment(&tree, &conn, commitment),
            Err(IdentityError::DatabaseError(
                rusqlite::Error::IntegralValueOutOfRange(0, -1)
            ))
        ));
    }

    #[test]
    fn test_register_duplicate_commitment_fails() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        let mut tree = MerkleTree::new(5).unwrap();
        let commitment = "0000000000000000000000000000000000000000000000000000000000000001";

        register_identity(&mut tree, &mut conn, commitment, RoleCode::Human, 100).unwrap();

        let err = register_identity(
            &mut tree,
            &mut conn,
            commitment,
            RoleCode::AiAgent, // Even with different role
            101,
        )
        .unwrap_err();

        match err {
            IdentityError::DuplicateCommitment(msg) => {
                assert!(msg.contains("already registered"));
            }
            _ => panic!("expected DuplicateCommitment error, got {err:?}"),
        }
    }

    #[test]
    fn test_register_identity_normalizes_uppercase_hex() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        let mut tree = MerkleTree::new(5).unwrap();
        // Register with uppercase hex
        let commitment_upper = "000000000000000000000000000000000000000000000000000000000000ABCD";
        let expected_lower = commitment_upper.to_ascii_lowercase();

        let result =
            register_identity(&mut tree, &mut conn, commitment_upper, RoleCode::Human, 100)
                .expect("registration should succeed");

        assert_eq!(result.leaf_index, 0);

        // Verify it was stored as lowercase (commitment_hex is the PK)
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM vrp_identities WHERE commitment_hex = ?1)",
                params![expected_lower],
                |row| row.get(0),
            )
            .expect("query failed");

        assert!(
            exists,
            "commitment should be stored as lowercase in vrp_identities"
        );
    }

    #[test]
    fn registration_response_uses_canonical_64char_hex() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        let mut tree = MerkleTree::new(20).unwrap();
        let commitment = "0000000000000000000000000000000000000000000000000000000000000003";

        let result = register_identity(&mut tree, &mut conn, commitment, RoleCode::Human, 7)
            .expect("registration should succeed");

        assert_eq!(
            result.root_hex.len(),
            64,
            "registration root_hex must be canonical 64-char hex: got {}",
            result.root_hex
        );
        assert!(
            result
                .root_hex
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'a'..='f')),
            "root_hex must be lowercase: {}",
            result.root_hex
        );
        assert_eq!(
            result.path_elements.len(),
            20,
            "depth-20 tree => 20 path elements"
        );
        for (i, h) in result.path_elements.iter().enumerate() {
            assert_eq!(
                h.len(),
                64,
                "path_elements[{i}] must be canonical 64-char hex: got {h}"
            );
            assert!(
                h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
                "path_elements[{i}] must be lowercase: {h}"
            );
        }
    }

    #[test]
    fn test_register_identity_uppercase_is_duplicate_of_lowercase() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&conn).unwrap();

        let mut tree = MerkleTree::new(5).unwrap();

        // Register with lowercase
        let lower = "000000000000000000000000000000000000000000000000000000000000abcd";
        register_identity(&mut tree, &mut conn, lower, RoleCode::Human, 100)
            .expect("first registration should succeed");

        // Try to register with uppercase (same value, different case)
        let upper = "000000000000000000000000000000000000000000000000000000000000ABCD";
        let err = register_identity(&mut tree, &mut conn, upper, RoleCode::Human, 101)
            .expect_err("duplicate should fail");

        match err {
            IdentityError::DuplicateCommitment(_) => {}
            _ => panic!("expected DuplicateCommitment, got {err:?}"),
        }
    }
}
