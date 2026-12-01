// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashMap;
use std::fmt::Debug;
use std::fmt::Display;
use std::sync::LazyLock;

use byte_wrapper::HexArray;
use serde::Deserialize;
use serde::Serialize;

const CA_LIST: [(&str, &str); 13] = [
    (
        "8f0cbe3a97c472338679b5119c90b7587d141851329cde5d5135a3a56352ba96",
        "production-metro-rot",
    ),

    (
        "9ec2611280aecfd3b59c2db5d62a191a4e1072002300fef3c724f61bfd9cec16",
        "production-observer-rot",
    ),
    (
        "f62eb434dd27302521d12958a7c3c18c69f6e0239361654f0a09e5cc554e0fab",
        "production-cosmo-rot",
    ),
    (
        "5796ee3433f840519c3bcde73e19ee82ccb6af3857eddaabb928b8d9726d93c0",
        "production-gimlet-rot",
    ),
    (
        "31942f8d53dc908c5cb338bdcecb204785fa87834e8b18f706fc972a42886c8b",
        "production-psc-rot",
    ),
    (
        "5c69a42ee1f1e6cd5f356d14f81d46f8dbee783bb28777334226c689f169c0eb",
        "production-sidecar-rot",
    ),
    (
        "855a51518d13dd696a8102a5b2436bb2e8c39a6c0102909fce0a32adc6b76fb4",
        "staging-cosmo-rot",
    ),
    (
        "55944706448b6e2302395b6eac93da514586824025b22b46e33c2c3f90d12bfd",
        "staging-metro-rot",
    ),
    (
        "ff811321e587bd3e0749d8fd85e3e8c3bea5d623d87e1d0752c829aea7eb4108",
        "staging-observer-rot",
    ),
    (
        "11594bb5548a757e918e6fe056e2ad9e084297c9555417a025d8788eacf55daf",
        "staging-gimlet-rot",
    ),
    (
        "f592d8f109b81881221eed5af6438abad9b5df8c220b9129c03763e7e10b22c7",
        "staging-psc-rot",
    ),
    (
        "1432cc4cfe5688c51b55546fe37837c753cfbc89e8c3c6aabcf977fdf0c41e27",
        "staging-sidecar-rot",
    ),
    (
        "84332ef8279df87fbb759dc3866cbc50cd246fbb5a64705a7e60ba86bf01c27d",
        "test-bart",
    ),
];
static CA_MAP: LazyLock<HashMap<&str, &str>> =
    LazyLock::new(|| HashMap::from(CA_LIST));

/// The RoT Key Table Hash, which identifies a CA that signed a Hubris image.
///
/// Used in [`RotTags`] and [`RotBootloaderTags`].
///
/// This is usually a lowercase hexadecimal string, but this is not enforced by
/// the library.
///
/// [`RotTags`]: crate::RotTags
/// [`RotBootloaderTags`]: crate::RotBootloaderTags
#[derive(
    Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize,
)]
#[cfg_attr(any(test, feature = "proptest"), derive(test_strategy::Arbitrary))]
#[serde(transparent)]
pub struct RotKeyTableHash(pub String);

impl RotKeyTableHash {
    /// Create a `RotKeyTableHash` from a string.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Returns a string slice of the underlying string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Create a `RotKeyTableHash` from an array of 32 bytes.
    pub fn from_bytes(hash: [u8; 32]) -> Self {
        Self(HexArray(hash).to_string())
    }

    /// Returns a friendly name for the CA this RKTH represents, if one is
    /// known. Returns `None` otherwise.
    pub fn friendly_ca_name(&self) -> Option<&'static str> {
        CA_MAP.get(self.as_str()).copied()
    }
}

impl AsRef<str> for RotKeyTableHash {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Debug for RotKeyTableHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl Display for RotKeyTableHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.friendly_ca_name().unwrap_or(self.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::rkth::CA_LIST;
    use crate::rkth::CA_MAP;

    #[test]
    fn ensure_consistency() {
        // no duplicate keys
        assert_eq!(CA_MAP.len(), CA_LIST.len());
        // no duplicate values
        let values = CA_MAP.values().collect::<HashSet<_>>();
        assert_eq!(values.len(), CA_LIST.len());
        // CA_LIST is ordered by friendly name
        for [(_, v1), (_, v2)] in CA_LIST.array_windows() {
            assert!(v1 < v2, "{v1} incorrectly placed before {v2} in CA_LIST");
        }
    }
}
