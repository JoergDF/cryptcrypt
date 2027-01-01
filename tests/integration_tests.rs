use expectrl::{Session, Expect, Regex};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use std::fs;

// timeout in seconds for encryption/decryption
const LONG_TIMEOUT: u32 = 600;

#[test]
fn test_password_entry() {
    let test_file = "test_cli";
    let test_file_enc = test_file.to_owned() + ".cce";

    let test_data = vec![3; 256];
    fs::write(test_file, &test_data).unwrap();

    //
    // encrypt
    //

    let executable_path = env!("CARGO_BIN_EXE_cryptcrypt");
    let mut cmd = Command::new(executable_path);
    cmd.arg(test_file);

    let mut p = Session::spawn(cmd).unwrap();

    // set a timeout so test doesn't hang forever on unexpected output
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));

    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    p.expect("Repeat password:").unwrap();
    p.send_line("test-it").unwrap();

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        // `get_process()` returns `conpty::Process`
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    // check that encrypted file was created
    assert!(fs::exists(&test_file_enc).unwrap());

    //
    // decrypt
    //

    // delete test file, should be recreated during decryption
    let _ = fs::remove_file(test_file);
    assert!(!fs::exists(test_file).unwrap());

    let mut cmd = Command::new(executable_path);
    cmd.arg("-d");
    cmd.arg(test_file_enc.clone());
    
    let mut p = Session::spawn(cmd).unwrap();

    // set a timeout so test doesn't hang forever on unexpected output
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));

    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }
    
    // check that decrypted file was created
    assert!(fs::exists(test_file).unwrap());
    // decrypted data must match original data
    assert_eq!(fs::read(test_file).unwrap(), test_data);

    // cleanup
    let _ = fs::remove_file(test_file);
    let _ = fs::remove_file(test_file_enc);
}

#[test]
fn test_missing_usb_key() {
    let test_file = "test_missing_usb_key";

    let test_data = vec![5; 256];
    fs::write(test_file, &test_data).unwrap();

    let executable_path = env!("CARGO_BIN_EXE_cryptcrypt");
    let mut cmd = Command::new(executable_path);
    cmd.arg("-u");
    cmd.arg(test_file);

    let mut p = Session::spawn(cmd).unwrap();

    // set a timeout so test doesn't hang forever on unexpected output
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));

    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    p.expect("Repeat password:").unwrap();
    p.send_line("test-it").unwrap();

    p.expect("Error: FIDO authenticator missing").unwrap();
    p.expect("Try again? [Y/n] ").unwrap();
    // p.expect(Regex(r"Error:.*FIDO authenticator missing.*\r?\n")).unwrap();
    // p.expect(Regex(r"Try again\? \[Y/n\] ")).unwrap();
    p.send_line("y").unwrap();
    

    p.expect("Error: FIDO authenticator missing").unwrap();
    p.expect("Try again? [Y/n]").unwrap();
    p.send_line("Y").unwrap();

    p.expect("Error: FIDO authenticator missing").unwrap();
    p.expect("Try again? [Y/n]").unwrap();
    p.send_line("").unwrap();

    p.expect("Error: FIDO authenticator missing").unwrap();
    p.expect("Try again? [Y/n]").unwrap();
    p.send_line("n").unwrap();

    p.expect("Error: User abort").unwrap();

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 1));
    }
    #[cfg(windows)]
    {
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 1);
    }

    // cleanup
    let _ = fs::remove_file(test_file);
}

#[test]
fn test_verbose() {
    let test_file1 = "test_verbose1";
    let test_file2 = "test_verbose2";
    let test_dir = "test_verbose_dir";
    let test_dir_enc = test_dir.to_owned() + ".cce";

    let test_file1_path = PathBuf::from(test_dir).join(test_file1);
    let test_file2_path = PathBuf::from(test_dir).join(test_file2);

    //
    // encrypt
    //

    // create dir with files
    fs::create_dir_all(test_dir).unwrap();
    fs::write(test_file1_path, [1; 256]).unwrap();
    fs::write(test_file2_path, [2; 256]).unwrap();
    
    let executable_path = env!("CARGO_BIN_EXE_cryptcrypt");
    let mut cmd = Command::new(executable_path);
    cmd.arg("-v");
    cmd.arg(test_dir);

    let mut p = Session::spawn(cmd).unwrap();
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));
    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();
    p.expect("Repeat password:").unwrap();
    p.send_line("test-it").unwrap();

    // check progress indication is shown
    p.expect(".").unwrap();
    // check checksum is shown
    p.expect("SHA256 checksum:").unwrap();
    p.expect(test_dir_enc.clone()).unwrap();

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        // `get_process()` returns `conpty::Process`
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    //
    // decrypt
    //
    
    let _ = fs::remove_dir_all(test_dir);

    let mut cmd = Command::new(executable_path);
    cmd.arg("-d");
    cmd.arg("-v");
    cmd.arg(test_dir_enc.clone());

    let mut p = Session::spawn(cmd).unwrap();
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));
    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    // check progress indication is shown
    p.expect(".").unwrap();
 
    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    // cleanup
    let _ = fs::remove_dir_all(test_dir);
    let _ = fs::remove_file(test_dir_enc);

}


#[test]
fn test_verbose_verbose_list() {
    let test_file1 = "test_vverbose1";
    let test_file2 = "test_vverbose2";
    let test_dir = "test_vverbose_dir";
    let test_dir_enc = test_dir.to_owned() + ".cce";

    let test_file1_path = PathBuf::from(test_dir).join(test_file1);
    let test_file2_path = PathBuf::from(test_dir).join(test_file2);

    //
    // encrypt
    //

    // create dir with files
    fs::create_dir_all(test_dir).unwrap();
    fs::write(test_file1_path, [1; 256]).unwrap();
    fs::write(test_file2_path, [2; 256]).unwrap();
    
    let executable_path = env!("CARGO_BIN_EXE_cryptcrypt");
    let mut cmd = Command::new(executable_path);
    cmd.arg("-vv");
    cmd.arg(test_dir);

    let mut p = Session::spawn(cmd).unwrap();
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));
    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();
    p.expect("Repeat password:").unwrap();
    p.send_line("test-it").unwrap();

    // check header is shown
    p.expect("---").unwrap();
    p.expect("File format version:").unwrap();
    p.expect(Regex("Archive: +true")).unwrap();
    p.expect("---").unwrap();

    p.expect(Regex(r"Output is written to file.*\.cce")).unwrap();

    // read element list followed by checksum and check that it contains all required patterns
    let m = p.expect(Regex(".*SHA256 checksum:")).unwrap();
    let m_string = String::from_utf8_lossy(m.as_bytes());
    assert_eq!(m_string.matches("directory").count(), 1);
    assert_eq!(m_string.matches("file").count(),      2);
    assert_eq!(m_string.matches(test_dir).count(),    3);
    assert_eq!(m_string.matches(test_file1).count(),  1);
    assert_eq!(m_string.matches(test_file2).count(),  1);

    // check cce-file in line with checksum is shown
    p.expect(test_dir_enc.clone()).unwrap();

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        // `get_process()` returns `conpty::Process`
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    //
    // list archive
    //
    
    // delete the archive's directory
    let _ = fs::remove_dir_all(test_dir);

    let mut cmd = Command::new(executable_path);
    cmd.arg("-l");
    cmd.arg(test_dir_enc.clone());

    let mut p = Session::spawn(cmd).unwrap();
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));
    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    // check for file listing
    // lines of file/directory can be in random order, therefore skip directory and expect any of the 2 files
    p.set_expect_lazy(true); // required on windows os, doesn't matter on other os
    p.expect(Regex(r"file.*test_vverbose[1,2]")).unwrap();
    p.expect(Regex(r"file.*test_vverbose[1,2]")).unwrap();
    p.set_expect_lazy(false); // restore default (gready)

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    // check: list-mode must not create the archive's directory
    assert!(!fs::exists(test_dir).unwrap());

    //
    // decrypt
    //

    let mut cmd = Command::new(executable_path);
    cmd.arg("-d");
    cmd.arg("-vv");
    cmd.arg(test_dir_enc.clone());

    let mut p = Session::spawn(cmd).unwrap();
    p.set_expect_timeout(Some(Duration::from_secs(LONG_TIMEOUT.into())));
    p.expect("Enter password:").unwrap();
    p.send_line("test-it").unwrap();

    // check header is shown
    p.expect("---").unwrap();
    p.expect("File format version:").unwrap();
    p.expect(Regex("Archive: +true")).unwrap();
    p.expect("---").unwrap();
 
    p.expect("Archive file is extracted to directory").unwrap();

    // check for file listing
    // lines of file/directory can be in random order, therefore skip directory and expect any of the 2 files
    p.set_expect_lazy(true); // required on windows os, doesn't matter on other os
    p.expect(Regex(r"file.*test_vverbose[1,2]")).unwrap();
    p.expect(Regex(r"file.*test_vverbose[1,2]")).unwrap();
    p.set_expect_lazy(false); // restore default (gready)

    // check exit 
    #[cfg(unix)]
    {
        use expectrl::process::unix::WaitStatus;
        use expectrl::Eof;

        p.expect(Eof).unwrap();
        assert_eq!(p.get_process().wait().unwrap(), WaitStatus::Exited(p.get_process().pid(), 0));
    }
    #[cfg(windows)]
    {
        assert_eq!(p.get_process().wait(Some(LONG_TIMEOUT * 1000)).unwrap(), 0);
    }

    // cleanup
    let _ = fs::remove_dir_all(test_dir);
    let _ = fs::remove_file(test_dir_enc);
}