-- Explicit migration custody. Original v1 manifest rows are retained verbatim;
-- current projections contain only independently admitted v2 events.
CREATE TABLE pq_legacy_manifest_archives (
 server_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,
 legacy_records_sha256 TEXT NOT NULL CHECK(length(legacy_records_sha256)=64 AND legacy_records_sha256 NOT GLOB '*[^0-9a-f]*'),
 legacy_head_seq INTEGER NOT NULL CHECK(legacy_head_seq>0 AND legacy_head_seq<=9007199254740991),
 legacy_head_hash TEXT NOT NULL CHECK(length(legacy_head_hash)=64),
 legacy_genesis_hash TEXT NOT NULL CHECK(length(legacy_genesis_hash)=64),
 projection_json TEXT NOT NULL,
 migration_event_hash TEXT NOT NULL CHECK(length(migration_event_hash)=64),
 approval_json TEXT NOT NULL,
 archived_at TEXT NOT NULL DEFAULT(datetime('now')),
 PRIMARY KEY(server_id,channel_id,legacy_records_sha256),
 UNIQUE(server_id,channel_id,migration_event_hash)
);
CREATE TABLE pq_legacy_manifest_events (
 server_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,
 legacy_records_sha256 TEXT NOT NULL,
 event_seq INTEGER NOT NULL CHECK(event_seq>0),
 event_hash TEXT NOT NULL CHECK(length(event_hash)=64),
 event_json TEXT NOT NULL,
 response_json TEXT,
 PRIMARY KEY(server_id,channel_id,legacy_records_sha256,event_seq),
 FOREIGN KEY(server_id,channel_id,legacy_records_sha256)
  REFERENCES pq_legacy_manifest_archives(server_id,channel_id,legacy_records_sha256)
);
CREATE TRIGGER pq_legacy_manifest_archive_immutable BEFORE UPDATE ON pq_legacy_manifest_archives
 BEGIN SELECT RAISE(ABORT,'retained manifest provenance is immutable'); END;
CREATE TRIGGER pq_legacy_manifest_event_immutable BEFORE UPDATE ON pq_legacy_manifest_events
 BEGIN SELECT RAISE(ABORT,'retained manifest bytes are immutable'); END;

-- A replica can retain a witnessed old authority payload without installing
-- its classical projection or treating it as a current device enrollment.
CREATE TABLE pq_legacy_manifest_provenance (
 server_id INTEGER NOT NULL, channel_id TEXT NOT NULL,
 authority_event_seq INTEGER NOT NULL CHECK(authority_event_seq>0),
 authority_event_hash TEXT NOT NULL CHECK(length(authority_event_hash)=64),
 manifest_seq INTEGER NOT NULL CHECK(manifest_seq>0),
 manifest_hash TEXT NOT NULL CHECK(length(manifest_hash)=64),
 payload_json TEXT NOT NULL,
 PRIMARY KEY(server_id,channel_id,authority_event_seq)
);
CREATE TRIGGER pq_legacy_manifest_provenance_immutable BEFORE UPDATE ON pq_legacy_manifest_provenance
 BEGIN SELECT RAISE(ABORT,'legacy authority payload provenance is immutable'); END;

-- A receipt binds the immutable source, replacement, exact dual-signed request
-- and authority acceptance. Attachment recovery descriptors remain encrypted.
CREATE TABLE pq_content_migrations (
 server_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,
 object_kind TEXT NOT NULL,
 object_id TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64 AND source_sha256 NOT GLOB '*[^0-9a-f]*'),
 target_sha256 TEXT NOT NULL CHECK(length(target_sha256)=64 AND target_sha256 NOT GLOB '*[^0-9a-f]*'),
 target_epoch INTEGER NOT NULL CHECK(target_epoch>0 AND target_epoch<=9007199254740991),
 authorization_sha256 TEXT NOT NULL CHECK(length(authorization_sha256)=64),
 target_body_sha256 TEXT NOT NULL CHECK(length(target_body_sha256)=64),
 request_json TEXT NOT NULL,
 receipt_json TEXT NOT NULL,
 completed_at TEXT NOT NULL DEFAULT(datetime('now')),
 PRIMARY KEY(server_id,channel_id,object_kind,object_id,source_sha256)
);
CREATE INDEX pq_content_migrations_channel ON pq_content_migrations(server_id,channel_id,object_kind,object_id);
CREATE TRIGGER pq_content_migration_immutable BEFORE UPDATE ON pq_content_migrations
 BEGIN SELECT RAISE(ABORT,'migration source and authorization receipts are immutable'); END;

-- Staged ciphertext is never a public object until the signed CAS commits.
-- Filename is an internal fixed-custody identifier, not a request pathname.
CREATE TABLE pq_attachment_migration_stages (
 server_id INTEGER NOT NULL,
 channel_id TEXT NOT NULL,
 stage_id TEXT NOT NULL CHECK(length(stage_id)=64),
 attachment_id TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64),
 target_sha256 TEXT NOT NULL CHECK(length(target_sha256)=64),
 ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes>=0),
 target_epoch INTEGER NOT NULL CHECK(target_epoch>0 AND target_epoch<=9007199254740991),
 target_key_id TEXT NOT NULL CHECK(length(target_key_id)=64),
 staged_by TEXT NOT NULL,
 filename TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT(datetime('now')),
 expires_at INTEGER NOT NULL,
 committed_at TEXT,
 PRIMARY KEY(server_id,stage_id)
);
CREATE INDEX pq_attachment_migration_source ON pq_attachment_migration_stages(server_id,channel_id,attachment_id,source_sha256);

