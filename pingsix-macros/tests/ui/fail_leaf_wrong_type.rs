#![allow(dead_code)]

use pingsix_macros::EncryptFields;

#[derive(EncryptFields)]
struct Config {
    #[encrypt]
    credentials: std::collections::HashMap<String, String>,
}

fn main() {}
