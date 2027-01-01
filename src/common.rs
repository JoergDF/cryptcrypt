use std::{fs::File, io::Read, io::Write, io};
use std::path::PathBuf;
use rpassword::prompt_password;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use sha3::Sha3_512;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice, SecretString};
use zeroize::{Zeroize, Zeroizing, ZeroizeOnDrop};
use argon2::Argon2;
use chacha20poly1305::XChaCha20Poly1305;
use aes_gcm_siv::{Aes256GcmSiv, Nonce, KeySizeUser, aead::{Aead, Generate, Key, KeyInit}};
use rand::{Rng, SeedableRng};
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use typenum::Unsigned;
use ctap_hid_fido2::{
    fidokey::{
        get_info::{InfoParam, InfoOption}, 
        CredentialExtension, MakeCredentialArgsBuilder, AssertionExtension, GetAssertionArgsBuilder
    }, 
    Cfg, FidoKeyHidFactory, verifier
};

use crate::{Result, CHUNK_SIZE, MAX_KEYFILE_CHUNKS, KEY_SIZE};


/// Encrypted in-memory storage for secret data.
///
/// Keeps plaintext out of memory as long as possible by storing it
/// in an encrypted buffer and zeroizing sensitive data on drop.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct CryptMemory {
    /// Key used to encrypt and decrypt the stored payload.
    key: [u8; <Aes256GcmSiv as KeySizeUser>::KeySize::USIZE],
    /// Nonce used for the authenticated encryption operation.
    nonce: Nonce,
    /// Ciphertext produced from the original plaintext buffer.
    data: Vec<u8>,
    /// Original length of the plaintext before encryption.
    cleartext_len: usize,
}

impl CryptMemory {
    /// Creates a new encrypted in-memory secret from the provided plaintext bytes.
    ///
    /// A fresh random key and nonce are generated for each instance, and the
    /// plaintext is encrypted before it is stored in memory.
    ///
    /// # Arguments
    /// - `buf_in`: Plaintext bytes to encrypt and store in memory.
    ///
    /// # Returns
    /// - `Ok(Self)` containing an encrypted in-memory representation of the input
    /// - `Err` if encryption fails
    fn new(buf_in: &[u8]) -> Result<Self> {
        let cleartext_len = buf_in.len();
        let key = Key::<Aes256GcmSiv>::generate();
        let cipher = Aes256GcmSiv::new(&key);
        let nonce = Nonce::generate();
        let data = cipher.encrypt(&nonce, buf_in)?;
        Ok( Self{key: key.into(), nonce, data, cleartext_len} )
    }

    /// Decrypts the stored ciphertext and returns the original plaintext bytes.
    ///
    /// This method authenticates and decrypts the payload using the internally
    /// stored key and nonce.
    ///
    /// # Returns
    /// - `Ok(buf_out)` containing the original decrypted bytes
    /// - `Err` if authentication or decryption fails
    fn decrypt(&mut self) -> Result<Vec<u8>> {
        let cipher = Aes256GcmSiv::new_from_slice(&self.key)?;
        let buf_out = cipher.decrypt(&self.nonce, self.data.as_slice())?;
        Ok(buf_out)
    }
}

/// Creates file encryption/decryption ciphers.
#[derive(Default)]
pub struct KeyBuilder {
    /// Whether the password should be entered twice for confirmation.
    verify_password: bool,
    /// Encrypted password retained between header and body cipher creation.
    password: CryptMemory,
    /// Argon2 cost parameters used for password hashing
    argon2_params: argon2::Params,
    /// FIDO2 credential ID used to request the authenticator's hmac-secret.
    pub credential_id_fido: Option<Vec<u8>>,
    /// FIDO2 hmac-secret returned by USB key, concatenated with password
    hmac_secret_fido: Option<CryptMemory>,
    /// Hash of keyfile, concatenated with password
    keyfile_hash: Option<CryptMemory>,
}

impl KeyBuilder {
    pub fn new(verify_password: bool) -> Self {
        let it = Self::default();
        let argon2_params = if cfg!(test) || cfg!(fuzzing) {
            // Argon2 costs: default, faster, for testing
            argon2::Params::default()
        } else {
            // Argon2 costs: memory: 2 GB, number of passes: 4, degree of parallelism: 4
            argon2::Params::new(2_097_152, 4, 4, Some(KEY_SIZE)).unwrap()
        };
        Self { verify_password, argon2_params, ..it }
    }

    /// Prompts the user to enter a password from the terminal.
    ///
    /// In test mode, returns a hardcoded test password. In normal mode, reads a password
    /// from user input, optionally verifying it matches a repeated entry.
    /// Password is encrypted, so it is harder to get it with a memory dump. If a USB security key is used, 
    /// the password would otherwise stay in memory for quite a long time as cleartext.
    ///
    /// # Returns
    /// - `Err` if passwords don't match (when verify=true), I/O error or encryption error
    pub fn get_password_from_user(&mut self) -> Result<()> {
        let mut password = SecretString::from(
            if cfg!(test) || cfg!(fuzzing) {
                if !cfg!(fuzzing) { println!("!!! Test-password used !!!"); }
                "abc123test".to_string()
            } else {
                prompt_password("Enter password: ")?
            }
        );

        if self.verify_password {
            let mut password_rep = SecretString::from( 
                if cfg!(test) || cfg!(fuzzing) {
                    "abc123test".to_string()
                } else {
                    prompt_password("Repeat password: ")? 
                }
            );

            if password.expose_secret() != password_rep.expose_secret() {
                return Err("Passwords do not match!".into());
            }
            password_rep.zeroize();
        }

        self.password = CryptMemory::new(password.expose_secret().as_bytes())?;
        password.zeroize();

        Ok(())
    }

    /// Prompts the user to enter a PIN for the USB security key from the terminal.
    /// 
    /// # Returns
    /// - `Ok(pin)` containing the pin
    /// - `Err` if there is an I/O error
    fn get_fido_pin_from_user() -> Result<SecretString> {
        let pin = SecretString::from(
            prompt_password("Enter PIN of USB security key: ")?
        );
        Ok(pin)
    }

    /// Reads and hashes a key file using SHA3-512. If it does not exist, creates a random 64 MB key file.
    ///
    /// Opens the key file and reads it in chunks (up to MAX_KEYFILE_CHUNKS chunks of CHUNK_SIZE 
    /// bytes each, i.e. max. 64 MB), updating a SHA3-512 hasher with each chunk. If the file is smaller 
    /// than the chunk buffer, it stops reading when EOF is reached.
    /// If the key file does not exist, creates it and writes MAX_KEYFILE_CHUNKS random chunks into it, 
    /// updating a SHA3-512 hasher with each chunk. 
    /// Encrypts the hash (a 64-byte array) and assigns it to self.keyfile_hash.
    ///  
    /// # Arguments
    /// - `keyfilepath`: Path to the key file
    ///
    /// # Returns
    /// - `Ok(())` on success
    /// - `Err` if a file operation or encryption failed
    pub fn read_and_hash_keyfile(&mut self, keyfilepath: &PathBuf) -> Result<()> {
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut hasher = Sha3_512::new();
        
        if keyfilepath.try_exists()? {
            let mut f_in  = File::open(keyfilepath)?;
            for _ in 0..MAX_KEYFILE_CHUNKS {
                let count_in = f_in.read(&mut buf)?;
                if count_in == 0 { 
                    break;
                }
                hasher.update(&buf[..count_in]);
            }
        } else {
            let mut f_out = File::create(keyfilepath)?;
            for _ in 0..MAX_KEYFILE_CHUNKS {
                let mut rng = ChaCha20Rng::try_from_rng(&mut SysRng)?;
                rng.fill_bytes(&mut buf);
                f_out.write_all(&buf)?;
                hasher.update(&buf);
            }
            println!("Created new keyfile: {}", keyfilepath.display());
        }

        let mut hash = hasher.finalize();
        self.keyfile_hash = Some(CryptMemory::new(&hash)?);
        hash.zeroize();

        Ok(())
    }

    /// Retrieves an hmac-secret from the connected FIDO2 authenticator and
    /// stores it in `self.hmac_secret_fido`.
    ///
    /// Requires exactly one authenticator with the hmac-secret extension,
    /// enforced user verification, and a PIN. If `credential_id` is `None`,
    /// registers a new credential with the authenticator and saves its
    /// credential ID in `self.credential_id_fido`. Otherwise, uses the supplied
    /// credential ID.
    ///
    /// # Arguments
    /// - `salt`: Salt supplied to the authenticator's hmac-secret extension
    /// - `credential_id`: Optional credential ID to use for the assertion
    ///
    /// # Returns
    /// - `Ok(())` if the hmac-secret was retrieved and stored
    /// - `Err` if the authenticator is missing or unsupported, PIN input or
    ///   device interaction fails, or the credential response is invalid
    fn usb_fido2_hmac_secret(&mut self, salt: &[u8], credential_id: Option<Vec<u8>>) -> Result<()> {
        let rp_id = "cryptcrypt.cce";
        let mut credential_public_key = None;

        let devs = ctap_hid_fido2::get_fidokey_devices();
        if devs.is_empty() {
            return Err("FIDO authenticator missing".into());
        } else if devs.len() > 1 {
            return Err("Exactly one FIDO authenticator supported, disconnect all but one.".into());
        }

        let device = FidoKeyHidFactory::create_by_params(
            &[devs[0].param.clone()],
            &Cfg::init(),
        )?;

        if !device.enable_info_param(&InfoParam::ExtensionsHmacSecret)? {
            return Err("FIDO authenticator does not support the hmac-secret extension".into());
        }

        if Some(true) != device.enable_info_option(&InfoOption::AlwaysUv)? {
            return Err("User verification on FIDO authenticator not enforced".into());   
        }

        let mut pin = 
        if Some(true) == device.enable_info_option(&InfoOption::ClientPin)? {
            Self::get_fido_pin_from_user()?
        } else {
            return Err("PIN on FIDO authenticator not enabled".into())
        };

        if credential_id.is_none() {
            // get credential ID
            println!("Registering USB security key...");

            let challenge = verifier::create_challenge();
            let ext = CredentialExtension::HmacSecret(Some(true));
            let make_credential_args = MakeCredentialArgsBuilder::new(rp_id, &challenge)
                .pin(pin.expose_secret())
                .extensions(&[ext])
                .build();
            let attestation = device.make_credential_with_args(&make_credential_args)?;
            
            let find = attestation
                .extensions
                .iter()
                .find(|&it| matches!(it, CredentialExtension::HmacSecret(Some(true))));
            if find.is_none() {
                return Err("FIDO authenticator connection error".into());
            }
            
            let verify_result = verifier::verify_attestation(rp_id, &challenge, &attestation);
            if !verify_result.is_success {
                return Err("FIDO authenticator connection error".into());
            }

            credential_public_key = Some(verify_result.credential_public_key);
            self.credential_id_fido = Some(verify_result.credential_id);
        } else {
            self.credential_id_fido = credential_id;
        }

        println!("Requesting data from USB security key...");

        // get hmac secret
        let challenge = verifier::create_challenge();
        let ext = AssertionExtension::HmacSecret(Some(salt.try_into()?));

        let get_assertion_args = GetAssertionArgsBuilder::new(rp_id, &challenge)
            .pin(pin.expose_secret())
            .credential_id(self.credential_id_fido.as_ref().unwrap())
            .extensions(&[ext])
            .build();
        let assertions = device.get_assertion_with_args(&get_assertion_args)?;
        pin.zeroize();

        let assertion = assertions
            .first()
            .ok_or("FIDO authenticator connection error")?;

        let find = assertion
            .extensions
            .iter()
            .find(|it| matches!(it, AssertionExtension::HmacSecret(_)));
        self.hmac_secret_fido =
        if let Some(AssertionExtension::HmacSecret(Some(hmac_sec))) = find {
            Some(CryptMemory::new(hmac_sec)?)
        } else {
            return Err("FIDO authenticator connection error".into())
        };
        
        if let Some(cred_pub_key) = credential_public_key 
        && !verifier::verify_assertion(rp_id, &cred_pub_key, &challenge, assertion) {
            return Err("FIDO authenticator connection error".into());
        }
        
        println!("USB security key end");

        Ok(())
    }

    /// Gets user confirmation if previous operation should be repeated.
    /// 
    /// # Returns
    /// - Ok((true)) if user enters 'y', 'Y' or nothing
    /// - Ok((false)) if user enters 'n' or 'N'
    /// - Err() if io operation fails
    fn user_confirmation() -> Result<bool>{
        loop {
            print!("Try again? [Y/n] ");
            io::stdout().flush()?;
            let mut input = String::new();
            let byte_count = io::stdin().read_line(&mut input)?;
            if byte_count > 0 {
                match input.trim().to_lowercase().as_str() {
                    "y" | "" => return Ok(true),
                        "n" => return Ok(false),
                        _ => println!("Please enter 'y' or 'n'."),
                }
            }
        }
    }

    /// Retrieves and caches an hmac-secret from a connected FIDO2 authenticator.
    ///
    /// If `self.hmac_secret_fido` is unset, delegates to
    /// `usb_fido2_hmac_secret` to retrieve the secret and store it 
    /// in `self.hmac_secret_fido` or an error is returned (e.g. USB security key 
    /// is not connected), then user is asked about trying it again.
    ///
    /// # Arguments
    /// - `salt`: Salt supplied to the authenticator's hmac-secret extension
    /// - `credential_id`: Optional credential ID to use for the assertion
    ///
    /// # Returns
    /// - `Ok(())` if the hmac-secret is already cached or was retrieved
    /// - `Err` if user confirmation fails or user aborts
    pub fn usb_fido(&mut self, salt: &[u8], credential_id: Option<Vec<u8>>) -> Result<()> {
        if self.hmac_secret_fido.is_none() {
            loop {
                match self.usb_fido2_hmac_secret(salt, credential_id.clone()) {
                    Ok(()) => break,
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        if !Self::user_confirmation()? {
                            return Err("User abort".into());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Derives output key material (OKM) using HKDF-SHA256.
    ///
    /// HKDF (HMAC-based Key Derivation Function) expands a pseudo-random key (PRK)
    /// into a derived key of specified length using provided info bytes.
    ///
    /// # Arguments
    /// - `key`: The pseudo-random key (PRK) for HKDF with length 32. 
    /// - `salt`: Salt bytes
    /// - `info`: Information bytes for HKDF expand phase.
    ///
    /// # Returns
    /// - `Ok(okm)` output key material
    /// - `Err` if PRK length is invalid or requested output length is invalid
    fn key_derivation(key: &SecretSlice<u8>, salt: &[u8], info: &[u8]) -> Result<SecretSlice<u8>> {
        let hk = Hkdf::<Sha256>::new(Some(salt), key.expose_secret());
        let mut okm = SecretSlice::from(vec![0u8; KEY_SIZE]);
        hk.expand(info, okm.expose_secret_mut())
            .map_err(|e| format!("Invalid length for HKDF expand: {:?}", e))?;
        Ok(okm)
    }

    /// Creates the encryption ciphers used for the file header.
    ///
    /// Derives a key with Argon2 using `salt_pw`, then derives separate 
    /// XChaCha20-Poly1305 and AES-256-GCM-SIV keys with HKDF-SHA256 using `salt_enc`.
    ///
    /// # Arguments
    /// - `salt_pw`: Salt used for Argon2 password hashing
    /// - `salt_enc`: Salt used for HKDF key derivation
    ///
    /// # Returns
    /// - `Ok((cipher_cha, cipher_aes))` containing the header encryption ciphers
    /// - `Err` if password input, password hashing, key derivation, or cipher
    ///   initialization fails
    pub fn create_header_ciphers(&mut self, salt_pw: &[u8], salt_enc: &[u8]) -> Result<(XChaCha20Poly1305, Aes256GcmSiv)> {
        let mut key = SecretSlice::from(vec![0u8; KEY_SIZE]);
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::default(), self.argon2_params.clone());
        argon.hash_password_into(&self.password.decrypt()?, salt_pw, key.expose_secret_mut())
            .map_err(|_e| "Failed to hash password")?;

        let key_cha = Self::key_derivation(&key, salt_enc, "header-xchacha20poly1305".as_bytes())?;
        let key_aes = Self::key_derivation(&key, salt_enc, "-header-aes-256-gcm-siv-".as_bytes())?;
        key.zeroize();

        let cipher_cha = XChaCha20Poly1305::new_from_slice(key_cha.expose_secret())?;
        let cipher_aes = Aes256GcmSiv::new_from_slice(key_aes.expose_secret())?;

        Ok((cipher_cha, cipher_aes))
    }

    /// Creates the encryption ciphers used for the file body.
    ///
    /// Combines the password with any stored key-file hash and FIDO2
    /// hmac-secret, derives a key with Argon2 using `salt_pw`, then derives
    /// separate XChaCha20-Poly1305 and AES-256-GCM-SIV keys with HKDF-SHA256
    /// using `salt_enc`.
    ///
    /// # Arguments
    /// - `salt_pw`: Salt used for Argon2 password hashing
    /// - `salt_enc`: Salt used for HKDF key derivation
    ///
    /// # Returns
    /// - `Ok((cipher_cha, cipher_aes))` containing the body encryption ciphers
    /// - `Err` if decrypting a stored secret, password hashing, key derivation,
    ///   or cipher initialization fails
    pub fn create_body_ciphers(&mut self, salt_pw: &[u8], salt_enc: &[u8]) -> Result<(XChaCha20Poly1305, Aes256GcmSiv)> {
        let mut pwd = Zeroizing::new(
            Vec::with_capacity(64 + 32 + self.password.cleartext_len)
        );

        if let Some(ref mut keyfile_hash) = self.keyfile_hash {
            pwd.extend(keyfile_hash.decrypt()?);
        }

        if let Some(ref mut hmac_secret) = self.hmac_secret_fido {
            pwd.extend(hmac_secret.decrypt()?);
        }
        
        pwd.extend(self.password.decrypt()?);

        let mut key = SecretSlice::from(vec![0u8; KEY_SIZE]);
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::default(), self.argon2_params.clone());
        argon.hash_password_into(&pwd, salt_pw, key.expose_secret_mut()).map_err(|_e| "Failed to hash password")?;
        pwd.zeroize();

        let key_cha = Self::key_derivation(&key, salt_enc, "body-xchacha20poly1305".as_bytes())?;
        let key_aes = Self::key_derivation(&key, salt_enc, "-body-aes-256-gcm-siv-".as_bytes())?;
        key.zeroize();
        
        let cipher_cha = XChaCha20Poly1305::new_from_slice(key_cha.expose_secret())?;
        let cipher_aes = Aes256GcmSiv::new_from_slice(key_aes.expose_secret())?;

        Ok((cipher_cha, cipher_aes))
    }
}


// ======================================================================
// Unit tests
// ======================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use aes_gcm_siv::aead::Aead;
    use crate::{AES_NONCE_SIZE, CHA_NONCE_SIZE, SALT_SIZE};

    #[test]
    fn test_crypt_memory() {
        let plaintext = b"sensitive test data";
        let mut memory = CryptMemory::new(plaintext).unwrap();

        assert_eq!(memory.cleartext_len, plaintext.len());
        assert_ne!(memory.data, plaintext);
        assert_eq!(memory.decrypt().unwrap(), plaintext);

        let mut empty_memory = CryptMemory::new(&[]).unwrap();
        assert_eq!(empty_memory.cleartext_len, 0);
        assert!(empty_memory.decrypt().unwrap().is_empty());

        memory.data[0] ^= 1;
        assert!(memory.decrypt().is_err());
    }

    #[test]
    fn test_get_password_from_user() {
        let mut kb = KeyBuilder::new(false);
        kb.get_password_from_user().unwrap();
        assert_eq!("abc123test".as_bytes(), kb.password.decrypt().unwrap());

        let mut kb = KeyBuilder::new(true);
        kb.get_password_from_user().unwrap();
        assert_eq!("abc123test".as_bytes(), kb.password.decrypt().unwrap());
    }

    #[test]
    fn test_read_and_hash_keyfile() {
        // create a key file
        let filepath_kf = PathBuf::from("test_key_rh.bin");
        let filepath_kf_miss1 = PathBuf::from("test_key_rh_miss1.bin");
        let filepath_kf_miss2 = PathBuf::from("test_key_rh_miss2.bin");
        let mut data_kf = vec![0; 100];
        rand::rng().fill_bytes(&mut data_kf);
        fs::write(&filepath_kf, data_kf).unwrap();

        // repeated read should return the same hash which should not be all zeros
        let mut kb1 = KeyBuilder::new(false);
        let mut kb2 = KeyBuilder::new(false);
        kb1.read_and_hash_keyfile(&filepath_kf).unwrap();
        kb2.read_and_hash_keyfile(&filepath_kf).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 64]);

        // empty file
        let data_kf = [];
        fs::write(&filepath_kf, data_kf).unwrap();
        kb1.read_and_hash_keyfile(&filepath_kf).unwrap();
        kb2.read_and_hash_keyfile(&filepath_kf).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 64]);

        // big file
        let data_kf = vec![0xa5; MAX_KEYFILE_CHUNKS * CHUNK_SIZE];
        fs::write(&filepath_kf, data_kf).unwrap();
        kb1.read_and_hash_keyfile(&filepath_kf).unwrap();
        kb2.read_and_hash_keyfile(&filepath_kf).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 64]);
        assert_eq!(hash1, [99, 156, 63, 99, 213, 86, 96, 27, 220, 11, 31, 10, 234, 101, 119, 139, 122, 
            59, 25, 100, 123, 117, 228, 221, 221, 146, 153, 84, 180, 58, 61, 173, 179, 123, 42, 147, 174, 
            218, 253, 180, 123, 193, 189, 243, 192, 158, 103, 106, 15, 176, 114, 190, 65, 136, 47, 76, 253,
            38, 80, 178, 84, 31, 219, 50]);

        // bigger-than-max file
        let data_kf = vec![0xa5; (MAX_KEYFILE_CHUNKS + 1) * CHUNK_SIZE];
        fs::write(&filepath_kf, data_kf).unwrap();
        kb1.read_and_hash_keyfile(&filepath_kf).unwrap();
        kb2.read_and_hash_keyfile(&filepath_kf).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();        
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 64]);
        assert_eq!(hash1, [99, 156, 63, 99, 213, 86, 96, 27, 220, 11, 31, 10, 234, 101, 119, 139, 122, 
            59, 25, 100, 123, 117, 228, 221, 221, 146, 153, 84, 180, 58, 61, 173, 179, 123, 42, 147, 174, 
            218, 253, 180, 123, 193, 189, 243, 192, 158, 103, 106, 15, 176, 114, 190, 65, 136, 47, 76, 253,
            38, 80, 178, 84, 31, 219, 50]);

        // more than chunk size
        let mut data_kf = vec![0; CHUNK_SIZE + 10];
        rand::rng().fill_bytes(&mut data_kf);
        fs::write(&filepath_kf, data_kf).unwrap();
        kb1.read_and_hash_keyfile(&filepath_kf).unwrap();
        kb2.read_and_hash_keyfile(&filepath_kf).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();   
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 64]);

        // key files do not exist
        kb1.read_and_hash_keyfile(&filepath_kf_miss1).unwrap();
        let hash1 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_ne!(hash1, [0u8; 64]);
        assert!(fs::exists(&filepath_kf_miss1).unwrap());
        assert_eq!(fs::metadata(&filepath_kf_miss1).unwrap().len(), (MAX_KEYFILE_CHUNKS * CHUNK_SIZE) as u64);

        kb2.read_and_hash_keyfile(&filepath_kf_miss2).unwrap();
        let hash2 = kb2.keyfile_hash.as_mut().unwrap().decrypt().unwrap();   
        assert_ne!(hash1, hash2);
        assert_ne!(hash2, [0u8; 64]);
        assert!(fs::exists(&filepath_kf_miss2).unwrap());
        assert_eq!(fs::metadata(&filepath_kf_miss2).unwrap().len(), (MAX_KEYFILE_CHUNKS * CHUNK_SIZE) as u64);

        // previously missing files
        kb1.read_and_hash_keyfile(&filepath_kf_miss1).unwrap();
        let hash3 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_eq!(hash1, hash3);
        kb1.read_and_hash_keyfile(&filepath_kf_miss2).unwrap();
        let hash4 = kb1.keyfile_hash.as_mut().unwrap().decrypt().unwrap();
        assert_eq!(hash2, hash4);

        // cleanup
        let _ = fs::remove_file(&filepath_kf);
        let _ = fs::remove_file(&filepath_kf_miss1);
        let _ = fs::remove_file(&filepath_kf_miss2);
    }

    #[test]
    fn test_key_derivation() {
        let key: [u8; KEY_SIZE] = rand::random();
        let key_sec = SecretSlice::from(key.to_vec());
        let salt: [u8; SALT_SIZE] = rand::random();
        let info = [0xa; 12];

        // output shouldn't change if called again
        let okm1 = KeyBuilder::key_derivation(&key_sec, &salt, &info).unwrap();
        let okm2 = KeyBuilder::key_derivation(&key_sec, &salt, &info).unwrap();
        assert_eq!(okm1.expose_secret(), okm2.expose_secret());
        assert_eq!(okm1.expose_secret().len(), KEY_SIZE);
        assert_ne!(okm1.expose_secret(), [0; KEY_SIZE]);
        assert_ne!(okm1.expose_secret(), key);

        // different output on different info input
        let info = [0xb; 12];
        let okm3 = KeyBuilder::key_derivation(&key_sec, &salt, &info).unwrap();
        assert_ne!(okm1.expose_secret(), okm3.expose_secret());

        // different output on different info input
        let mut salt4 = salt;
        salt4[0] ^= 0xFF;
        let okm4 = KeyBuilder::key_derivation(&key_sec, &salt4, &info).unwrap();
        assert_ne!(okm3.expose_secret(), okm4.expose_secret());

        // different output on different key input
        let mut key4 = key;
        key4[0] ^= 0x01;
        let okm5 = KeyBuilder::key_derivation(&SecretSlice::from(key4.to_vec()), &salt4, &info).unwrap();
        assert_ne!(okm4.expose_secret(), okm5.expose_secret());

        // Even empty salt, should produce a valid non-zero key
        let salt6= [];
        let okm6 = KeyBuilder::key_derivation(&key_sec, &salt6, &info).unwrap();
        assert_ne!(okm6.expose_secret(), [0u8; KEY_SIZE]);
        assert_ne!(okm1.expose_secret(), okm6.expose_secret());
    }

    #[test]
    fn test_create_header_ciphers() {
        let salt_pw = [1u8; SALT_SIZE];
        let salt_enc = [2u8; SALT_SIZE];

        let mut kb = KeyBuilder::new(false);
        kb.get_password_from_user().unwrap();
        let (cipher_cha, cipher_aes) = kb
            .create_header_ciphers(&salt_pw, &salt_enc).unwrap();

        // both ciphers must be able to encrypt/decrypt a message
        let nonce_cha = [0u8; CHA_NONCE_SIZE];
        let nonce_aes = [0u8; AES_NONCE_SIZE];
        let plaintext = b"header-data";

        let ct_cha = cipher_cha.encrypt(&nonce_cha.into(), plaintext.as_ref()).unwrap();
        let pt_cha = cipher_cha.decrypt(&nonce_cha.into(), ct_cha.as_ref()).unwrap();
        assert_eq!(pt_cha, plaintext);

        let ct_aes = cipher_aes.encrypt(&nonce_aes.into(), plaintext.as_ref()).unwrap();
        let pt_aes = cipher_aes.decrypt(&nonce_aes.into(), ct_aes.as_ref()).unwrap();
        assert_eq!(pt_aes, plaintext);

        // changing the salt changes the derived key / ciphertext
        let mut kb2 = KeyBuilder::new(false);
        kb2.get_password_from_user().unwrap();
        let (cipher_cha2, cipher_aes2) = kb2
            .create_header_ciphers(&[9u8; SALT_SIZE], &salt_enc) .unwrap();

        let ct_cha2 = cipher_cha2.encrypt(&nonce_cha.into(), plaintext.as_ref()).unwrap();
        let ct_aes2 = cipher_aes2.encrypt(&nonce_aes.into(), plaintext.as_ref()).unwrap();
        assert_ne!(ct_cha, ct_cha2);
        assert_ne!(ct_aes, ct_aes2);
    }

    #[test]
    fn test_create_body_ciphers() {
        let salt_pw  = [1u8; SALT_SIZE];
        let salt_enc = [2u8; SALT_SIZE];

        let mut kb = KeyBuilder::new(false);
        kb.get_password_from_user().unwrap();        
        let _ = kb.create_header_ciphers(&salt_pw, &salt_enc).unwrap();

        let (cipher_cha, cipher_aes) = kb
            .create_body_ciphers(&salt_pw, &salt_enc).unwrap();

        // both ciphers must be able to encrypt/decrypt a message
        let nonce_cha = [0u8; CHA_NONCE_SIZE];
        let nonce_aes = [0u8; AES_NONCE_SIZE];
        let plaintext = b"body-data";

        let ct_cha = cipher_cha.encrypt(&nonce_cha.into(), plaintext.as_ref()).unwrap();
        let pt_cha = cipher_cha.decrypt(&nonce_cha.into(), ct_cha.as_ref()).unwrap();
        assert_eq!(pt_cha, plaintext);

        let ct_aes = cipher_aes.encrypt(&nonce_aes.into(), plaintext.as_ref()).unwrap();
        let pt_aes = cipher_aes.decrypt(&nonce_aes.into(), ct_aes.as_ref()).unwrap();
        assert_eq!(pt_aes, plaintext);

        // changing the salt changes the derived key / ciphertext
        let mut kb2 = KeyBuilder::new(false);
        kb2.get_password_from_user().unwrap();
        let _ = kb2.create_header_ciphers(&[9u8; SALT_SIZE], &salt_enc).unwrap();
        let (cipher_cha2, cipher_aes2) = kb2
            .create_body_ciphers(&[9u8; SALT_SIZE], &salt_enc).unwrap();    

        let ct_cha2 = cipher_cha2.encrypt(&nonce_cha.into(), plaintext.as_ref()).unwrap();
        let ct_aes2 = cipher_aes2.encrypt(&nonce_aes.into(), plaintext.as_ref()).unwrap();
        assert_ne!(ct_cha, ct_cha2);
        assert_ne!(ct_aes, ct_aes2);

        // with keyfile
        let keyfile = PathBuf::from("test_hdr_body_keyfile.bin");
        fs::write(&keyfile, vec![0xA5; 128]).unwrap();

        let mut kb = KeyBuilder::new(false);
        kb.read_and_hash_keyfile(&keyfile).unwrap();
        kb.get_password_from_user().unwrap();        
        let _ = kb.create_header_ciphers(&salt_pw, &salt_enc).unwrap();
        let (cipher_cha3, cipher_aes3) = kb
            .create_body_ciphers(&salt_pw, &salt_enc).unwrap();

        let ct_cha3 = cipher_cha3.encrypt(&nonce_cha.into(), plaintext.as_ref()).unwrap();
        let pt_cha = cipher_cha3.decrypt(&nonce_cha.into(), ct_cha3.as_ref()).unwrap();
        assert_eq!(pt_cha, plaintext);

        let ct_aes3 = cipher_aes3.encrypt(&nonce_aes.into(), plaintext.as_ref()).unwrap();
        let pt_aes = cipher_aes3.decrypt(&nonce_aes.into(), ct_aes3.as_ref()).unwrap();
        assert_eq!(pt_aes, plaintext);

        // ciphertexts should change with keyfile
        assert_ne!(ct_cha, ct_cha3);
        assert_ne!(ct_aes, ct_aes3);
        
        let _ = fs::remove_file(&keyfile);
    }
}