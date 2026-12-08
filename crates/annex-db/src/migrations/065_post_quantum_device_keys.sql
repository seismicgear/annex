-- Preserve original capsules for explicitly authorized migration. New producers
-- must name the current format instead of inheriting a legacy default.
ALTER TABLE member_device_keys ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 1 CHECK(crypto_version IN(1,2));
ALTER TABLE member_device_keys ADD COLUMN ml_kem768_pub_hex TEXT
 CHECK(ml_kem768_pub_hex IS NULL OR (length(ml_kem768_pub_hex)=2368 AND ml_kem768_pub_hex NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE channel_key_epochs ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2 CHECK(crypto_version IN(2,3));
ALTER TABLE channel_device_key_wraps ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2 CHECK(crypto_version IN(2,3));
ALTER TABLE channel_legacy_device_wraps ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2 CHECK(crypto_version IN(2,3));

CREATE TRIGGER pq_device_keys_immutable BEFORE UPDATE OF crypto_version,ml_kem768_pub_hex ON member_device_keys
 WHEN NEW.crypto_version<>OLD.crypto_version OR NEW.ml_kem768_pub_hex IS NOT OLD.ml_kem768_pub_hex
 BEGIN SELECT RAISE(ABORT,'hybrid device keys are immutable'); END;
CREATE TRIGGER pq_device_keys_current BEFORE INSERT ON member_device_keys
 WHEN NEW.crypto_version=2 AND (NEW.ml_kem768_pub_hex IS NULL OR NEW.device_certificate IS NULL OR NEW.certificate_sha256 IS NULL)
 BEGIN SELECT RAISE(ABORT,'hybrid device enrollment requires both public keys and an issued certificate'); END;
CREATE TRIGGER pq_epoch_version_immutable BEFORE UPDATE OF crypto_version ON channel_key_epochs
 WHEN NEW.crypto_version<>OLD.crypto_version BEGIN SELECT RAISE(ABORT,'epoch crypto version is immutable'); END;
CREATE TRIGGER pq_device_wrap_version_immutable BEFORE UPDATE OF crypto_version ON channel_device_key_wraps
 WHEN NEW.crypto_version<>OLD.crypto_version BEGIN SELECT RAISE(ABORT,'wrap crypto version is immutable'); END;
CREATE TRIGGER pq_legacy_wrap_version_immutable BEFORE UPDATE OF crypto_version ON channel_legacy_device_wraps
 WHEN NEW.crypto_version<>OLD.crypto_version BEGIN SELECT RAISE(ABORT,'wrap crypto version is immutable'); END;
UPDATE channel_key_state SET required_epoch=MAX(required_epoch,current_epoch+1),revision=revision+1
 WHERE current_epoch>0 AND current_epoch<9007199254740991 AND revision<9007199254740991;

CREATE TABLE pq_device_proofs (
 server_id INTEGER NOT NULL, proof_sha256 TEXT NOT NULL
 CHECK(length(proof_sha256)=64 AND proof_sha256 NOT GLOB '*[^0-9a-f]*'),
 proof_json TEXT NOT NULL CHECK(length(proof_json)<=22373720),
 PRIMARY KEY(server_id,proof_sha256)
);
CREATE TRIGGER pq_device_proof_immutable BEFORE UPDATE ON pq_device_proofs
 BEGIN SELECT RAISE(ABORT,'membership proof references are immutable'); END;
