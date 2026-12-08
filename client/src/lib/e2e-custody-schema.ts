/** Shared local schema; classical records stay in dedicated migration-only stores. */
export const E2E_CUSTODY_VERSION = 7;
export const E2E_CUSTODY_STORES = [
  'device_secrets', 'channel_keys', 'device_keys_v2', 'active_devices_v2', 'channel_keyring_v2',
  'device_signing_keys_v1', 'device_certificates_v1', 'device_keys_v3', 'active_devices_v3',
  'channel_keyring_v3', 'device_signing_keys_v3', 'device_certificates_v2',
  'encryption_server_pins_v1', 'channel_manifest_pins_v1', 'channel_manifest_migration_pins_v3',
  'content_migration_journal_v3', 'content_migration_keys_v3', 'recovery_import_receipts_v3',
] as const;
export const RECOVERY_KEYRING_STORES = E2E_CUSTODY_STORES.filter(name =>
  name !== 'encryption_server_pins_v1' && name !== 'recovery_import_receipts_v3');
