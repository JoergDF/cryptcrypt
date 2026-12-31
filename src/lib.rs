use std::path::{self, PathBuf};
use std::error::Error;
use typenum::Unsigned;
use aes_gcm_siv::{Aes256GcmSiv, AeadCore};
use chacha20poly1305::{XChaCha20Poly1305};
use clap::Parser;
use parse_size::Config;

use crate::{encryption::Encryption, decryption::Decryption};


pub mod common;
pub mod common_io;
pub mod encryption;
pub mod decryption;
pub mod archive;


pub const FILE_FORMAT_VERSION: u8   = 7;
pub const ENCRYPTED_FILE_EXT: &str  = "cce";
pub const SPLIT_ENC_FILE_EXT: &str  = "c00";
pub const CHUNK_SIZE: usize         = 1_048_576;  // 1024 * 1024 bytes
pub const MAX_KEYFILE_CHUNKS: usize = 64;
pub const SALT_SIZE: usize          = 32; 
pub const KEY_SIZE: usize           = 32;
pub const FILE_ID_SIZE: usize       = 32;
pub const COMPRESS_LENGTH_SIZE: usize = 3;
pub const AES_NONCE_SIZE: usize     = <Aes256GcmSiv as AeadCore>::NonceSize::USIZE;      // 12 bytes
pub const CHA_NONCE_SIZE: usize     = <XChaCha20Poly1305 as AeadCore>::NonceSize::USIZE; // 24 bytes
pub const AES_TAG_SIZE: usize       = <Aes256GcmSiv as AeadCore>::TagSize::USIZE;        // 16 bytes
pub const CHA_TAG_SIZE: usize       = <XChaCha20Poly1305 as AeadCore>::TagSize::USIZE;   // 16 bytes
pub const MAX_CREDENTIAL_ID_FIDO_SIZE: usize = 256;
pub const HEADER_SIZE: usize = 5 * SALT_SIZE + FILE_ID_SIZE + 3 + MAX_CREDENTIAL_ID_FIDO_SIZE + CHA_NONCE_SIZE + CHA_TAG_SIZE + AES_NONCE_SIZE + AES_TAG_SIZE;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser, Debug)]
#[command(version, about, verbatim_doc_comment, long_about = None)]
#[command(after_help =
"If no option is given, input is encrypted. Providing a directory creates an encrypted archive.
With option -s the encrypted output is split into files with extensions .c00, .c01, .c02, ...
If a file ending in .c00 is decrypted, the whole split series will be read."
)]
/// Application for encryption and decryption of files or directories.
pub struct Args {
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

/// Run the code.
/// 
/// Parses command-line arguments and dispatches to either encryption or decryption
/// based on the provided flags.
pub fn run(args: Args) -> Result<()> {
    let filepaths: Vec<PathBuf> = args.files_or_directories.iter().map(|x| x.canonicalize()).collect::<std::io::Result<_>>()?;
    let keyfilepath = args.keyfile.map(path::absolute).transpose()?;
    let output_dir = args.out_dir.map(path::absolute).transpose()?;

    if args.decrypt || args.list_archive {
        Decryption::decrypt(&filepaths, output_dir.as_ref(), keyfilepath.as_ref(), args.verbose, args.list_archive)?;
    } else {
        Encryption::encrypt(&filepaths, output_dir.as_ref(), keyfilepath.as_ref(), args.usb_key, args.compress, &args.split, args.verbose)?;
    }

    Ok(())
}


// ======================================================================
// Unit tests
// ======================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use std::fs;
    use rand::Rng;

    const PRG: &str = "cryptcrypt";

    #[test]
    fn test_run_simple() {
        // check help
        let err = Args::try_parse_from([PRG, "-h"]).unwrap_err(); 
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("Usage: cryptcrypt"));

        // check version
        let err = Args::try_parse_from([PRG, "-V"]).unwrap_err(); 
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));

        // missing mandatory input
        let err = Args::try_parse_from([PRG, ""]).unwrap_err(); 
        assert_eq!(err.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn test_run_encdec() {
        let test_file = "test_run_encdec";
        let keyfile = "test_run_encdec_key";
        let test_dir_enc = "test_run_enc_dir";
        let test_dir_dec = "test_run_dec_dir";        

        // create test file
        let mut test_data = vec![0; 1024*1024*2+3];
        rand::rng().fill_bytes(&mut test_data);
        fs::write(test_file, &test_data).unwrap();
        
        // keyfile should not exist
        assert!(!fs::exists(keyfile).unwrap());

        // encrypt with keyfile, compression, output directory, split
        let args = Args::try_parse_from([PRG, test_file, "-k", keyfile, "-z", "-o", test_dir_enc, "-s", "100,1k"]).unwrap();
        run(args).unwrap();

        // check keyfile was created
        let test_file_enc = PathBuf::from(test_dir_enc).join(test_file).with_added_extension(SPLIT_ENC_FILE_EXT);
        assert!(fs::exists(keyfile).unwrap());
        assert!(fs::exists(&test_file_enc).unwrap());
        assert_eq!(fs::metadata(&test_file_enc).unwrap().len(), 100);

        // decrypt to an directory
        let args = Args::try_parse_from([PRG, test_file_enc.to_str().unwrap(), "-k", keyfile, "-o", test_dir_dec, "-d"]).unwrap();
        run(args).unwrap();

        // check decrypted file
        let test_file_dec = PathBuf::from(test_dir_dec).join(test_file);
        assert!(fs::exists(&test_file_dec).unwrap());
        assert_eq!(fs::read(&test_file_dec).unwrap(), test_data);

        // cleanup
        let _ = fs::remove_file(test_file);
        let _ = fs::remove_file(keyfile);
        let _ = fs::remove_dir_all(test_dir_enc);
        let _ = fs::remove_dir_all(test_dir_dec);        
    }
}