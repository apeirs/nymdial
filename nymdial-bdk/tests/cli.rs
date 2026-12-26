//! The command itself, as far as it goes without a network.

use std::process::{Command, Output};

use bdk_wallet::bitcoin::{bip32::Xpriv, NetworkKind, PrivateKey};
use nymdial_bdk::bdk_wallet;

const XPUB: &str =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";

fn run(args: &[&str]) -> (Output, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_nymdial-bdk")).args(args).output().unwrap();
    let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    (o, all)
}

#[test]
fn private_keys_are_refused_wherever_they_are_and_never_printed() {
    let file = tempfile::NamedTempFile::new().unwrap();
    for key in [
        Xpriv::new_master(NetworkKind::Main, &[0x42; 32]).unwrap().to_string(),
        Xpriv::new_master(NetworkKind::Test, &[0x42; 32]).unwrap().to_string(),
        PrivateKey::from_slice(&[0x42; 32], NetworkKind::Main).unwrap().to_wif(),
    ] {
        let d = format!("wpkh({key})");
        std::fs::write(file.path(), &d).unwrap();
        let path = file.path().to_str().unwrap();
        for args in [
            vec!["sync", "--server", "example.org:50002", "--descriptor", &d],
            vec!["sync", "--server", "example.org:50002", "--descriptor-file", path],
            vec!["sync", "--server", &d],
            vec!["--no-such-option", &key],
            vec![&d],
        ] {
            let (o, all) = run(&args);
            assert!(!o.status.success());
            assert!(!all.contains(&key[4..20]), "printed the key");
            assert!(all.contains("private key"), "{all}");
        }
    }
}

#[test]
fn bad_input_fails_before_the_network() {
    let good = format!("wpkh({XPUB}/<0;1>/*)");
    let s = "example.org:50002";
    for (args, want) in [
        (vec!["--server", s, "--descriptor", "hello"], "doesn't parse"),
        (vec!["--server", s, "--descriptor", &good, "--network", "signet"], "signet"),
        (vec!["--server", "tcp://example.org:50001", "--descriptor", &good], "TLS"),
        (vec!["--server", "example.org", "--descriptor", &good], "HOST:PORT"),
        (vec!["--server", s, "--descriptor", &good, "--pin", "abcd"], "64 hex digits"),
        (vec!["--server", s, "--descriptor", &good, "--tofu", "--pin-store", "/dev/null/x"], "pin store"),
        (vec!["--server", s], "--descriptor"),
    ] {
        let (o, all) = run(&[vec!["sync"], args].concat());
        assert!(!o.status.success());
        assert!(all.contains(want), "{want}: {all}");
        assert!(!all.contains("starting the mixnet"), "{all}");
    }
}
