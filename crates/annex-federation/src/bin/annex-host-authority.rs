//! Offline host custody/approval operations consume one protected operation file.
fn main(){
    let result=(||{
        let mut arguments=std::env::args_os().skip(1);
        if arguments.next().as_deref()!=Some(std::ffi::OsStr::new("--input")){return Err("Use annex-host-authority --input <protected-operation.json>".to_string());}
        let path=arguments.next().ok_or("Protected operation path is required")?;
        if arguments.next().is_some(){return Err("Unexpected host ceremony argument".into());}
        let value=annex_federation::host_provisioning::run(std::path::Path::new(&path))?;
        println!("{}",serde_json::to_string(&value).map_err(|_|"Public host result encoding failed")?);
        Ok::<(),String>(())
    })();
    if let Err(error)=result{eprintln!("Host authority operation refused: {error}");std::process::exit(1);}
}
