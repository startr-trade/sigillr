//! Compiles `proto/sigillr/lookup/v1/lookup.proto` with protox (pure Rust, no `protoc`) and
//! generates the tonic service and client with tonic-prost-build.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    let fds = protox::compile(["sigillr/lookup/v1/lookup.proto"], ["proto"])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .build_transport(false)
        .compile_fds(fds)?;
    Ok(())
}
