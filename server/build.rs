fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);

    // Support both local workspace layout:
    //   <repo>/server  + <repo>/ml/ml_service.proto
    // and Docker build layout:
    //   /app (Cargo.toml) + /app/ml/ml_service.proto
    let direct_ml_dir = manifest_dir.join("ml");
    let sibling_ml_dir = manifest_dir
        .parent()
        .map(|p| p.join("ml"))
        .unwrap_or_else(|| direct_ml_dir.clone());

    let ml_dir = if direct_ml_dir.exists() {
        direct_ml_dir
    } else {
        sibling_ml_dir
    };

    let proto_file = ml_dir.join("ml_service.proto");
    if !proto_file.exists() {
        return Err(format!(
            "Proto file not found: {} (CARGO_MANIFEST_DIR={})",
            proto_file.display(),
            manifest_dir.display()
        )
        .into());
    }

    println!("cargo:rerun-if-changed={}", proto_file.display());
    println!("cargo:rerun-if-changed={}", ml_dir.display());

    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[proto_file], &[ml_dir])?;
    Ok(())
}
