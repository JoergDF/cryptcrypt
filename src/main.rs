use std::path::{self, PathBuf};
use clap::Parser;
use std::process::ExitCode;
use parse_size::Config;
use cryptcrypt::encryption::Encryption;
use cryptcrypt::decryption::Decryption;
use cryptcrypt::Result;


#[derive(Parser)]
#[command(version, about, verbatim_doc_comment, long_about = None)]
#[command(after_help =
"If no option is given, input is encrypted. Providing a directory creates an encrypted archive.
With option -s the encrypted output is split into files with extensions .c00, .c01, .c02, ...
If a file ending in .c00 is decrypted, the whole split series will be read."
)]
/// Application for encryption and decryption of files or directories.
struct Args {
    /// Decrypt input (with extension '.cce' or for split series '.c00')
    #[arg(short, long, default_value_t = false)]
    decrypt: bool,

    /// Additional key file to supplement the password; if it does not exist, it is created
    #[arg(short, long)]
    keyfile: Option<PathBuf>,

    #[arg(short, long, default_value_t = false)]
    /// List elements of an archive, do not create its elements
    list_archive: bool,

    /// Output directory, it is created if it does not exist
    #[arg(short, long)]
    out_dir: Option<PathBuf>,

    /// Split encrypted data into pieces of binary byte sizes (e.g. 2g,3g,1g) [G|g|M|m|K|k]
    #[arg(short, long, value_delimiter = ',', 
      value_parser = |s: &str| { let cfg = Config::new().with_binary(); cfg.parse_size(s) })]
    split: Vec<u64>,

    /// Additional FIDO authenticator to supplement the password, automatically requested on decryption
    #[arg(short, long)]
    usb_key: bool,
    
    /// Show details about operations (-v: progress, file checksum; -vv: header, archive files)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Compress data before encryption, automatically detected on decryption
    #[arg(short = 'z', long, default_value_t = false)]
    compress: bool,

    /// Files/directories to be encrypted or decrypted. 
    /// Directories are archived/extracted.
    #[arg(required = true)]
    files_or_directories: Vec<PathBuf>,
}

/// Main entry point for the cryptcrypt application.
///
/// # Returns
/// - `ExitCode::SUCCESS` on successful completion
/// - `ExitCode::FAILURE` if an error occurs 
fn main() -> ExitCode {
    let result = run();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

/// Run the code.
/// 
/// Parses command-line arguments and dispatches to either encryption or decryption
/// based on the provided flags.
fn run() -> Result<()> {
    let args = Args::parse();

    let filepaths: Vec<PathBuf> = args.files_or_directories.iter().map(|x| x.canonicalize()).collect::<std::io::Result<_>>()?;
    let keyfilepath = args.keyfile.map(path::absolute).transpose()?;
    let output_dir = args.out_dir.map(path::absolute).transpose()?;

    if args.decrypt {
        Decryption::decrypt(&filepaths, output_dir.as_ref(), keyfilepath.as_ref(), args.verbose, args.list_archive)?;
    } else {
        Encryption::encrypt(&filepaths, output_dir.as_ref(), keyfilepath.as_ref(), args.usb_key, args.compress, &args.split, args.verbose)?;
    }

    Ok(())
}
