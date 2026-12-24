//! rustls configuration starting points, with the crypto provider explicit.

use rustls::{
    ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier, crypto::aws_lc_rs::default_provider,
};
use std::sync::Arc;

const VERSIONS: &str = "aws-lc supports the default protocol versions";

pub fn client() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect(VERSIONS)
}

pub fn server() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect(VERSIONS)
}
