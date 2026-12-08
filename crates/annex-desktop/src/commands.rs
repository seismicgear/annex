//! Save complete encrypted recovery artifacts through protected file descriptors.
use std::io::Write;
use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::{Zeroize, Zeroizing};
const SUITE:&str="xwing-mlkem768-x25519-hkdf-sha256-chacha20poly1305";

fn erase(value:&mut serde_json::Value){
    match value {
        serde_json::Value::String(text)=>text.zeroize(),
        serde_json::Value::Array(values)=>for value in values {erase(value);},
        serde_json::Value::Object(values)=>for value in values.values_mut(){erase(value);},
        _=>{},
    }
}
fn artifact_name(value:&serde_json::Value)->Result<String,String>{
    let denied=||"Only an encrypted recovery archive or its separate recovery key can be exported".to_string();
    let object=value.as_object().ok_or_else(denied)?;
    if object.get("version").and_then(|v|v.as_u64())!=Some(3)||object.get("suite").and_then(|v|v.as_str())!=Some(SUITE){return Err(denied());}
    let id=object.get("archiveId").and_then(|v|v.as_str()).ok_or_else(denied)?;
    if uuid::Uuid::parse_str(id).map(|v|v.to_string()!=id).unwrap_or(true){return Err(denied());}
    let hash=object.get("recipientSha256").and_then(|v|v.as_str()).ok_or_else(denied)?;
    if hash.len()!=64||!hash.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)){return Err(denied());}
    let binary=|field:&str,minimum:usize,maximum:usize|->Result<(),String>{
        let encoded=object.get(field).and_then(|v|v.as_str()).ok_or_else(denied)?;
        if encoded.len()>maximum.div_ceil(3)*4{return Err(denied());}
        let decoded=Zeroizing::new(STANDARD.decode(encoded).map_err(|_|denied())?);
        if decoded.len()<minimum||decoded.len()>maximum||STANDARD.encode(decoded.as_slice())!=encoded{return Err(denied());}Ok(())
    };
    let (kind,fields):(&str,&[&str])=match object.get("format").and_then(|v|v.as_str()) {
        Some("annex.recovery-key")=>{
            binary("seed",32,32)?;
            ("recovery-key",&["format","version","suite","archiveId","recipientSha256","seed"])
        },
        Some("annex.recovery-archive")=>{
            if object.get("purpose").and_then(|v|v.as_str())!=Some("identity-and-channel-custody"){return Err(denied());}
            binary("kemCiphertext",1120,1120)?;binary("wrappedKey",60,60)?;binary("ciphertext",29,16*1024*1024+28)?;
            ("backup",&["format","version","suite","purpose","archiveId","createdAt","identityId","pseudonymId","serverSlug","recipientSha256","kemCiphertext","wrappedKey","ciphertext"])
        },
        _=>return Err(denied()),
    };
    if object.len()!=fields.len()||object.keys().any(|key|!fields.contains(&key.as_str())){return Err(denied());}
    Ok(format!("annex-{kind}-{id}.json"))
}

/// Open a save-file dialog and write the provided JSON to the selected path.
///
/// Returns `Ok(Some(path))` when the file is saved, `Ok(None)` when the user
/// cancels the dialog, and `Err(...)` for I/O failures.
#[tauri::command]
pub(crate) fn export_identity_json(json: String) -> Result<Option<String>, String> {
    let json=Zeroizing::new(json);
    if json.len()>24*1024*1024{return Err("Recovery artifact exceeds its size limit".into());}
    let mut parsed:serde_json::Value=serde_json::from_str(&json).map_err(|_|"Invalid recovery artifact".to_string())?;
    let name=artifact_name(&parsed);erase(&mut parsed);let name=name?;
    let file_path = rfd::FileDialog::new()
        .add_filter("JSON", &["json"])
        .set_file_name(name)
        .save_file();

    let Some(path) = file_path else {
        return Ok(None);
    };

    let parent=annex_pq::custody_path::open_owner_custody_directory(path.parent().ok_or("Invalid recovery destination")?)
        .map_err(|_|"Choose an owner-controlled recovery destination".to_string())?;
    let mut file=annex_pq::custody_path::create_owner_custody_file(&path)
        .map_err(|_|"Choose an unused filename in an owner-controlled recovery folder".to_string())?;
    let saved=(||->std::io::Result<()>{
        file.write_all(json.as_bytes())?;file.sync_all()?;
        #[cfg(unix)] parent.sync_all()?;
        #[cfg(not(unix))] let _=&parent;
        Ok(())
    })();
    if saved.is_err(){
        let _=file.set_len(0);let _=file.sync_all();
        return Err("The complete recovery artifact could not be saved".into());
    }

    Ok(Some(path.display().to_string()))
}
