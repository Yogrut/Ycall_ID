fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let output = args.next().ok_or("用法：export-types <输出目录>")?;
    if args.next().is_some() {
        return Err("用法：export-types <输出目录>".into());
    }
    tsw_protocol::export_types(std::path::Path::new(&output))?;
    Ok(())
}
