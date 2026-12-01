//! What the user types as a backup recovery key: parsing must never
//! panic, and every key must survive display -> parse unchanged.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use velochat_client_store::RecoveryKey;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    typed: &'a str,
    key: [u8; 32],
}

fuzz_target!(|i: Input| {
    if let Ok(k) = RecoveryKey::parse(i.typed) {
        let again = RecoveryKey::parse(&k.display()).expect("displayed key parses");
        assert_eq!(again.as_bytes(), k.as_bytes());
    }
    let k = RecoveryKey::from_bytes(i.key);
    let shown = k.display();
    let back = RecoveryKey::parse(&shown).expect("displayed key parses");
    assert_eq!(back.as_bytes(), &i.key);
    // Lower case and dashes instead of spaces are accepted too.
    let typed = shown.to_lowercase().replace(' ', "-");
    assert_eq!(
        RecoveryKey::parse(&typed).expect("lower case").as_bytes(),
        &i.key
    );
});
