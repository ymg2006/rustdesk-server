use hbbs::common::gen_sk;
use std::{fs, process::Command};

#[test]
fn signing_keys_survive_restart_recovery_and_invalid_files() {
    const CHILD: &str = "RUSTDESK_KEY_FILE_TEST_CHILD";
    const NAME: &str = "signing_keys_survive_restart_recovery_and_invalid_files";
    if std::env::var_os(CHILD).is_some() {
        let (public, _) = gen_sk(0).unwrap();
        let private = fs::read("id_ed25519").unwrap();
        assert_eq!(gen_sk(0).unwrap().0, public);
        assert_eq!(fs::read("id_ed25519").unwrap(), private);
        fs::remove_file("id_ed25519.pub").unwrap();
        assert_eq!(gen_sk(0).unwrap().0, public);
        assert_eq!(fs::read_to_string("id_ed25519.pub").unwrap(), public);
        fs::write("id_ed25519.pub", "mismatched-public-key").unwrap();
        assert!(gen_sk(0).is_err());
        assert_eq!(fs::read("id_ed25519").unwrap(), private);
        assert_eq!(fs::read_to_string("id_ed25519.pub").unwrap(), "mismatched-public-key");
        fs::write("id_ed25519.pub", &public).unwrap();
        fs::write("id_ed25519", "malformed-private-key").unwrap();
        assert!(gen_sk(0).is_err());
        assert_eq!(fs::read_to_string("id_ed25519").unwrap(), "malformed-private-key");
        fs::write("id_ed25519", private).unwrap();
        assert_eq!(gen_sk(0).unwrap().0, public);
        println!("key-file-regression-completed");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .current_dir(directory.path()).env(CHILD, "1").output().unwrap();
    assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).contains("key-file-regression-completed"));
}
