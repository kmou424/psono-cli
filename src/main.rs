mod api_key;
mod auth;
mod automation;
mod cache;
mod cli;
mod client;
mod config;
mod crypto;
mod datastore;
mod entry;
mod error;
mod generate;
mod profiles;
mod read_vault;
mod session;
mod share;
mod totp;
mod transfer;
mod vault;

use std::{
    io::{self, Write},
    process::ExitCode,
};

use clap::Parser;

fn main() -> ExitCode {
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) if error.use_stderr() => {
            let _ = error.print();
            return ExitCode::from(2);
        }
        Err(help) => {
            let mut out = io::stdout().lock();
            return match out
                .write_all(help.to_string().as_bytes())
                .and_then(|()| out.flush())
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Error: {error}");
                    ExitCode::FAILURE
                }
            };
        }
    };
    let mut out = Stdout {
        writer: io::stdout().lock(),
        broken_pipe: false,
    };
    let result = cli.run(&mut out);
    if out.broken_pipe {
        return ExitCode::SUCCESS;
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Stdout {
    writer: io::StdoutLock<'static>,
    broken_pipe: bool,
}

impl Stdout {
    fn record<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        self.broken_pipe |= result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::BrokenPipe);
        result
    }
}

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.writer.write(bytes);
        self.record(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.writer.flush();
        self.record(result)
    }
}
