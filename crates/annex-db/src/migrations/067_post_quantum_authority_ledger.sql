-- Current application nonce admission is separate from semantic operation idempotency.
CREATE TABLE pq_federation_application_nonces (
 server_id INTEGER NOT NULL, issuer TEXT NOT NULL, nonce TEXT NOT NULL,
 request_sha256 TEXT NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(server_id,issuer,nonce), FOREIGN KEY(server_id) REFERENCES servers(id)
);
CREATE INDEX pq_federation_application_nonce_expiry ON pq_federation_application_nonces(server_id,expires_at);
