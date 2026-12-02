#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

    fn archive(name: &str, content: &[u8]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file(name, SimpleFileOptions::default().compression_method(CompressionMethod::Stored)).unwrap();
        writer.write_all(content).unwrap();
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn updater_archive_extraction_preserves_the_installer_bytes() {
        let target = tempfile::tempdir().unwrap();
        let bytes = archive("annex-installer.exe", b"MZ-disposable-test-fixture");
        let mut reader = ZipArchive::new(Cursor::new(bytes)).unwrap();
        // This is the validation/extraction sequence called by the pinned updater source.
        reader.validate_header_consistency().unwrap();
        reader.extract(target.path()).unwrap();
        assert_eq!(std::fs::read(target.path().join("annex-installer.exe")).unwrap(), b"MZ-disposable-test-fixture");
    }

    #[test]
    fn an_archive_entry_cannot_escape_the_update_directory() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("update");
        std::fs::create_dir(&destination).unwrap();
        let sentinel = root.path().join("outside.exe");
        std::fs::write(&sentinel, b"preserved").unwrap();
        let mut reader = ZipArchive::new(Cursor::new(archive("../outside.exe", b"replacement"))).unwrap();
        reader.validate_header_consistency().unwrap();
        assert!(reader.extract(&destination).is_err());
        assert_eq!(std::fs::read(sentinel).unwrap(), b"preserved");
    }

    #[test]
    fn inconsistent_local_filename_is_rejected_before_installer_writes() {
        let target = tempfile::tempdir().unwrap();
        let sentinel = target.path().join("annex-installer.exe");
        std::fs::write(&sentinel, b"existing installer").unwrap();
        let mut bytes = archive("annex-installer.exe", b"MZ-new-installer");
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
        assert_eq!(name_len, b"other-installer.exe".len());
        bytes[30..30 + name_len].copy_from_slice(b"other-installer.exe");
        let mut reader = ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert!(reader.validate_header_consistency().is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"existing installer");
        assert!(!target.path().join("other-installer.exe").exists());
    }

    #[test]
    fn inconsistent_local_crc_is_rejected_before_installer_writes() {
        let target = tempfile::tempdir().unwrap();
        let mut bytes = archive("annex-installer.exe", b"MZ-new-installer");
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        bytes[14] ^= 1; // CRC-32 in the local header; central-directory CRC is unchanged.
        let mut reader = ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert!(reader.validate_header_consistency().is_err());
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 0);
    }
}
