use clap::Parser;
use std::process::ExitCode;
use cryptcrypt::{run, Args};


/// Main entry point for the cryptcrypt application.
///
/// # Returns
/// - `ExitCode::SUCCESS` on successful completion
/// - `ExitCode::FAILURE` if an error occurs 
fn main() -> ExitCode {
    let args = Args::parse();

    let result = run(args);

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            //eprintln!("Error: {}", e);
            println!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}
