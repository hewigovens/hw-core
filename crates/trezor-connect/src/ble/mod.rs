mod backend;
mod bitcoin;
mod channel;
mod credentials;
mod device_prompts;
mod errors;
mod ethereum;
mod link;
mod nfc;
mod noise_dh;
mod pairing;
mod signing;
mod thp_backend;

pub use backend::BleBackend;

#[cfg(test)]
mod tests;
