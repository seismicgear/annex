fn main()->anyhow::Result<()> {
    let mut args=std::env::args_os().skip(1);
    let selector=args.next().ok_or_else(||anyhow::anyhow!("--input, --peer-input or --https-input is required"))?;
    let path=std::path::PathBuf::from(args.next().ok_or_else(||anyhow::anyhow!("a protected operation file is required"))?);
    if args.next().is_some(){anyhow::bail!("unexpected authority arguments");}
    let result=if selector=="--input"{annex_server::device_authority_provisioning::run(&path)?}
        else if selector=="--peer-input"{annex_server::device_authority_peer::provision(&path)?}
        else if selector=="--https-input"{annex_server::native_https::provision(&path)?}
        else{anyhow::bail!("unknown authority operation selector")};
    println!("{}",serde_json::to_string(&result)?);Ok(())
}
