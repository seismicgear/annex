CREATE TABLE pq_membership_assertions(
 server_id INTEGER NOT NULL, reference TEXT NOT NULL, pseudonym_id TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 receipt_json BLOB NOT NULL CHECK(length(receipt_json)<=4096),
 receipt_mac BLOB NOT NULL CHECK(length(receipt_mac)=32),
 PRIMARY KEY(server_id,reference)
);
CREATE INDEX pq_membership_assertion_expiry ON pq_membership_assertions(expires_at);
CREATE INDEX pq_membership_assertion_owner ON pq_membership_assertions(server_id,pseudonym_id);
