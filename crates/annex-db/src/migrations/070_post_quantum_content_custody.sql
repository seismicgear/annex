-- Additive custody for the explicit post-quantum content migration.
-- The existing migration ledger commits this schema and its marker atomically.
ALTER TABLE uploads ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 1 CHECK(crypto_version IN(1,2));
ALTER TABLE pq_attachment_migration_stages ADD COLUMN received_bytes INTEGER NOT NULL DEFAULT 0 CHECK(received_bytes>=0 AND received_bytes<=ciphertext_bytes);
ALTER TABLE pq_content_migrations ADD COLUMN source_message_id TEXT;
CREATE TABLE pq_payload_replacements(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,object_kind TEXT NOT NULL CHECK(object_kind IN('authority','outbox')),
 object_row INTEGER NOT NULL,payload_json TEXT NOT NULL,provenance_json TEXT NOT NULL,source_message_id TEXT,
 PRIMARY KEY(server_id,channel_id,object_kind,object_row)
);
CREATE TABLE pq_migration_cleanup(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,relative_path TEXT NOT NULL,source_sha256 TEXT,
 PRIMARY KEY(server_id,channel_id,relative_path)
);
CREATE TABLE pq_attachment_publications(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,message_id TEXT NOT NULL,upload_id TEXT NOT NULL,
 first_published_at TEXT NOT NULL DEFAULT(datetime('now')),
 PRIMARY KEY(server_id,message_id,upload_id)
);
INSERT OR IGNORE INTO pq_attachment_publications(server_id,channel_id,message_id,upload_id)
 SELECT a.server_id,m.channel_id,a.message_id,a.upload_id FROM message_uploads a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id;
INSERT OR IGNORE INTO pq_attachment_publications(server_id,channel_id,message_id,upload_id)
 SELECT a.server_id,a.channel_id,a.message_id,a.attachment_id FROM channel_authority_attachment_bindings a
 JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
 WHERE (a.removed_reason IS NULL OR a.removed_reason='detached') AND m.deleted_at IS NULL;
CREATE TRIGGER pq_record_attachment_publication AFTER INSERT ON message_uploads BEGIN
 INSERT OR IGNORE INTO pq_attachment_publications(server_id,channel_id,message_id,upload_id)
 SELECT NEW.server_id,m.channel_id,NEW.message_id,NEW.upload_id FROM messages m WHERE m.server_id=NEW.server_id AND m.message_id=NEW.message_id;
END;
DROP TRIGGER cleanup_unreferenced_message_upload;
CREATE TRIGGER cleanup_unreferenced_message_upload AFTER DELETE ON message_uploads BEGIN
 DELETE FROM uploads WHERE server_id=OLD.server_id AND upload_id=OLD.upload_id
 AND NOT EXISTS(SELECT 1 FROM message_uploads WHERE server_id=OLD.server_id AND upload_id=OLD.upload_id)
 AND NOT EXISTS(SELECT 1 FROM pq_attachment_publications a JOIN messages m ON m.server_id=a.server_id AND m.message_id=a.message_id
 WHERE a.server_id=OLD.server_id AND a.upload_id=OLD.upload_id AND m.deleted_at IS NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now')))
 AND NOT EXISTS(SELECT 1 FROM channel_reconciliation_guards g WHERE g.server_id=uploads.server_id AND g.channel_id=uploads.channel_id);
END;
CREATE TRIGGER pq_content_message_erased BEFORE DELETE ON messages BEGIN
 DELETE FROM pq_payload_replacements WHERE server_id=OLD.server_id AND channel_id=OLD.channel_id AND source_message_id=OLD.message_id;
 DELETE FROM pq_content_migrations WHERE server_id=OLD.server_id AND channel_id=OLD.channel_id AND source_message_id=OLD.message_id;
 DELETE FROM pq_attachment_publications WHERE server_id=OLD.server_id AND message_id=OLD.message_id;
END;
CREATE TRIGGER pq_content_message_removed AFTER UPDATE OF deleted_at ON messages WHEN NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL BEGIN
 DELETE FROM pq_payload_replacements WHERE server_id=NEW.server_id AND channel_id=NEW.channel_id AND source_message_id=NEW.message_id;
 DELETE FROM pq_content_migrations WHERE server_id=NEW.server_id AND channel_id=NEW.channel_id AND source_message_id=NEW.message_id;
 DELETE FROM pq_attachment_publications WHERE server_id=NEW.server_id AND message_id=NEW.message_id;
END;
CREATE TRIGGER pq_content_upload_erased BEFORE DELETE ON uploads BEGIN
 DELETE FROM pq_content_migrations WHERE server_id=OLD.server_id AND object_kind='attachment' AND object_id=OLD.upload_id;
 DELETE FROM pq_attachment_publications WHERE server_id=OLD.server_id AND upload_id=OLD.upload_id;
END;
CREATE TABLE pq_content_retirements(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,inventory_sha256 TEXT NOT NULL,
 request_json TEXT NOT NULL,receipt_json TEXT NOT NULL,completed_at TEXT NOT NULL DEFAULT(datetime('now')),
 PRIMARY KEY(server_id,channel_id,inventory_sha256)
);
CREATE TABLE pq_content_generation(server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,generation INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(server_id,channel_id));
CREATE TABLE pq_content_census(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,generation INTEGER NOT NULL,phase INTEGER NOT NULL,row_cursor INTEGER NOT NULL,complete INTEGER NOT NULL,
 PRIMARY KEY(server_id,channel_id)
);
CREATE TABLE pq_content_census_rows(
 server_id INTEGER NOT NULL,channel_id TEXT NOT NULL,object_kind TEXT NOT NULL,object_row INTEGER NOT NULL,
 source_sha256 TEXT NOT NULL,remaining INTEGER NOT NULL,capsule_count INTEGER NOT NULL,capsules_json TEXT NOT NULL,
 PRIMARY KEY(server_id,channel_id,object_kind,object_row)
);

CREATE TRIGGER pq_census_messages_insert AFTER INSERT ON messages BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_messages_update AFTER UPDATE ON messages BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_messages_delete AFTER DELETE ON messages BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_authority_events_insert AFTER INSERT ON channel_authority_events BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_authority_events_update AFTER UPDATE ON channel_authority_events BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_authority_events_delete AFTER DELETE ON channel_authority_events BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_pq_payload_replacements_insert AFTER INSERT ON pq_payload_replacements BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_pq_payload_replacements_update AFTER UPDATE ON pq_payload_replacements BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_pq_payload_replacements_delete AFTER DELETE ON pq_payload_replacements BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_federation_outbox_insert AFTER INSERT ON federation_outbox BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT c.server_id,NEW.channel_id,1 FROM channels c WHERE c.channel_id=NEW.channel_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_federation_outbox_update AFTER UPDATE ON federation_outbox BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT c.server_id,NEW.channel_id,1 FROM channels c WHERE c.channel_id=NEW.channel_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_federation_outbox_delete AFTER DELETE ON federation_outbox BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT c.server_id,OLD.channel_id,1 FROM channels c WHERE c.channel_id=OLD.channel_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_uploads_insert AFTER INSERT ON uploads BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_uploads_update AFTER UPDATE ON uploads BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_uploads_delete AFTER DELETE ON uploads BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_key_wraps_insert AFTER INSERT ON channel_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_key_wraps_update AFTER UPDATE ON channel_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_key_wraps_delete AFTER DELETE ON channel_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_device_key_wraps_insert AFTER INSERT ON channel_device_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_device_key_wraps_update AFTER UPDATE ON channel_device_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_device_key_wraps_delete AFTER DELETE ON channel_device_key_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_legacy_device_wraps_insert AFTER INSERT ON channel_legacy_device_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_legacy_device_wraps_update AFTER UPDATE ON channel_legacy_device_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT NEW.server_id,NEW.channel_id,1 WHERE NEW.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_channel_legacy_device_wraps_delete AFTER DELETE ON channel_legacy_device_wraps BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT OLD.server_id,OLD.channel_id,1 WHERE OLD.channel_id IS NOT NULL
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_message_edits_insert AFTER INSERT ON message_edits BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT m.server_id,m.channel_id,1 FROM messages m WHERE m.message_id=NEW.message_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_message_edits_update AFTER UPDATE ON message_edits BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT m.server_id,m.channel_id,1 FROM messages m WHERE m.message_id=NEW.message_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

CREATE TRIGGER pq_census_message_edits_delete AFTER DELETE ON message_edits BEGIN
 INSERT INTO pq_content_generation(server_id,channel_id,generation) SELECT m.server_id,m.channel_id,1 FROM messages m WHERE m.message_id=OLD.message_id
 ON CONFLICT(server_id,channel_id) DO UPDATE SET generation=generation+1;
END;

-- A replica may have pruned its old ciphertext cache while retaining the
-- immutable authority history. Only an admitted migration of that exact old
-- ciphertext may restore the same logical attachment; its UUID stays consumed.
CREATE TABLE pq_attachment_reinstatements (
 server_id INTEGER NOT NULL,
 upload_id TEXT NOT NULL,
 channel_id TEXT NOT NULL,
 message_id TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64),
 target_sha256 TEXT NOT NULL CHECK(length(target_sha256)=64),
 accepted_seq INTEGER NOT NULL CHECK(accepted_seq>0),
 accepted_hash TEXT NOT NULL CHECK(length(accepted_hash)=64),
 PRIMARY KEY(server_id,upload_id)
);
DROP TRIGGER reserve_upload_id;
CREATE TRIGGER reserve_upload_id AFTER INSERT ON uploads BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM upload_ids_used WHERE upload_id=NEW.upload_id)
   AND NOT EXISTS(
    SELECT 1 FROM upload_ids_used used
    JOIN pq_attachment_reinstatements permit ON permit.server_id=used.server_id AND permit.upload_id=used.upload_id
    JOIN pq_content_migrations receipt ON receipt.server_id=permit.server_id AND receipt.channel_id=permit.channel_id
      AND receipt.object_kind='attachment' AND receipt.object_id=permit.upload_id
      AND receipt.source_sha256=permit.source_sha256 AND receipt.target_sha256=permit.target_sha256
      AND receipt.source_message_id=permit.message_id
    JOIN channel_authority_attachment_bindings binding ON binding.server_id=permit.server_id
      AND binding.attachment_id=permit.upload_id AND binding.channel_id=permit.channel_id AND binding.message_id=permit.message_id
      AND binding.accepted_seq=permit.accepted_seq AND binding.accepted_hash=permit.accepted_hash AND binding.removed_reason IS NULL
    JOIN channel_authority_events event ON event.server_id=permit.server_id AND event.channel_id=permit.channel_id
      AND event.event_seq=permit.accepted_seq AND event.event_hash=permit.accepted_hash AND event.event_kind='"content_migrated"'
    JOIN messages parent ON parent.server_id=permit.server_id AND parent.channel_id=permit.channel_id
      AND parent.message_id=permit.message_id AND parent.deleted_at IS NULL
      AND (parent.expires_at IS NULL OR datetime(parent.expires_at)>datetime('now'))
    WHERE used.upload_id=NEW.upload_id AND used.server_id=NEW.server_id
      AND NEW.channel_id=permit.channel_id AND NEW.encrypted=1 AND NEW.crypto_version=2
      AND NEW.ciphertext_sha256=permit.target_sha256 AND NEW.epoch=receipt.target_epoch
      AND json_extract(binding.descriptor_json,'$.ciphertext_sha256')=NEW.ciphertext_sha256
      AND json_extract(binding.descriptor_json,'$.size_bytes')=NEW.size_bytes
      AND json_extract(binding.descriptor_json,'$.key_id')=NEW.key_id
   ) THEN RAISE(ABORT,'upload UUID remains reserved') END;
 INSERT OR IGNORE INTO upload_ids_used(upload_id,server_id) VALUES(NEW.upload_id,NEW.server_id);
 DELETE FROM pq_attachment_reinstatements WHERE server_id=NEW.server_id AND upload_id=NEW.upload_id;
END;


