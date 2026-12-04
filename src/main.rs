mod auth;
mod cli;
mod client;
mod config;
mod crypto;
mod datastore;
mod error;
mod profiles;
mod session;
mod totp;

use std::{io, process::ExitCode};

use clap::Parser;

fn main() -> ExitCode {
    match cli::Cli::parse().run(io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
