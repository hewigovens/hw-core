use trezor_noise_protocol::{DH, U8Array};
use trezor_noise_rust_crypto::sensitive::Sensitive;
use x25519_dalek::{PublicKey, StaticSecret};

/// Noise `25519` DH on x25519-dalek 3; trezor-noise-rust-crypto's own still pulls in curve25519-dalek 4.
pub(super) enum X25519 {}

impl DH for X25519 {
    type Key = Sensitive<[u8; 32]>;
    type Pubkey = [u8; 32];
    type Output = Sensitive<[u8; 32]>;

    fn name() -> &'static str {
        "25519"
    }

    fn genkey() -> Self::Key {
        let mut key = Self::Key::new();
        rand::fill(key.as_mut());
        key
    }

    fn pubkey(key: &Self::Key) -> Self::Pubkey {
        PublicKey::from(&StaticSecret::from(**key)).to_bytes()
    }

    fn dh(key: &Self::Key, pubkey: &Self::Pubkey) -> Result<Self::Output, ()> {
        let shared = StaticSecret::from(**key).diffie_hellman(&PublicKey::from(*pubkey));
        Ok(Self::Output::from_slice(shared.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(hex: &str) -> Sensitive<[u8; 32]> {
        Sensitive::from_slice(&hex::decode(hex).expect("valid hex"))
    }

    fn bytes(hex: &str) -> [u8; 32] {
        hex::decode(hex)
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    #[test]
    fn x25519_matches_rfc7748_vectors() {
        let alice = key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = key("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_pub = bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_pub = bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        assert_eq!(X25519::pubkey(&alice), alice_pub);
        assert_eq!(X25519::pubkey(&bob), bob_pub);
        assert_eq!(*X25519::dh(&alice, &bob_pub).expect("dh"), shared);
        assert_eq!(*X25519::dh(&bob, &alice_pub).expect("dh"), shared);
    }

    #[test]
    fn x25519_genkey_yields_distinct_working_keys() {
        let (a, b) = (X25519::genkey(), X25519::genkey());
        assert_ne!(*a, *b);
        let shared = X25519::dh(&a, &X25519::pubkey(&b)).expect("dh");
        assert_eq!(*shared, *X25519::dh(&b, &X25519::pubkey(&a)).expect("dh"));
    }
}
