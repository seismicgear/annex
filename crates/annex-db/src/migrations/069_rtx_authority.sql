-- Active RTX authors use independently issued dual-signature enrollments.
-- Retained classical bundles remain immutable; this table grants no authority
-- to rows whose protected author floor is absent, revoked or superseded.
CREATE TABLE pq_rtx_authors (
    server_id INTEGER NOT NULL,
    subject TEXT NOT NULL CHECK(length(subject)=64 AND subject NOT GLOB '*[^0-9a-f]*'),
    generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
    status TEXT NOT NULL CHECK(status IN ('active','revoked')),
    enrollment_sha256 TEXT NOT NULL CHECK(length(enrollment_sha256)=64 AND enrollment_sha256 NOT GLOB '*[^0-9a-f]*'),
    enrollment_json TEXT NOT NULL CHECK(length(enrollment_json)<=98304),
    registration_sha256 TEXT NOT NULL CHECK(length(registration_sha256)=64 AND registration_sha256 NOT GLOB '*[^0-9a-f]*'),
    device_id TEXT NOT NULL CHECK(length(device_id)=64 AND device_id NOT GLOB '*[^0-9a-f]*'),
    device_certificate_sha256 TEXT NOT NULL CHECK(length(device_certificate_sha256)=64 AND device_certificate_sha256 NOT GLOB '*[^0-9a-f]*'),
    accepted_handshake_id INTEGER NOT NULL,
    accepted_handshake_ref TEXT NOT NULL,
    token_epoch INTEGER NOT NULL CHECK(token_epoch>=0),
    floor_sha256 TEXT NOT NULL CHECK(length(floor_sha256)=64 AND floor_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY(server_id,subject),
    FOREIGN KEY(server_id) REFERENCES servers(id),
    FOREIGN KEY(accepted_handshake_id) REFERENCES vrp_handshake_log(id)
);
CREATE INDEX pq_rtx_authors_by_device ON pq_rtx_authors(server_id,subject,device_id);
CREATE TRIGGER pq_rtx_author_generation_monotone BEFORE UPDATE ON pq_rtx_authors
 WHEN NEW.generation<OLD.generation OR (NEW.generation=OLD.generation AND
      (NEW.enrollment_sha256<>OLD.enrollment_sha256 OR NEW.status<>OLD.status))
 BEGIN SELECT RAISE(ABORT,'RTX author generations cannot move backward or change in place'); END;

