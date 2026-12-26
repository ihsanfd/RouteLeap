// SPDX-License-Identifier: AGPL-3.0-only
//! Inventory embedded in the authorized 0.3.0-beta.2 setup executable.

const BETA2: [&str; 9] = [
    "5cbd3f07662862aebe3320d3c3651182b64a15240dfee66c34f6e8e023832cb7",
    "139e04b6e87c43fefda8d17fba0faa20bbbf4bd93bdcb4197bdcaa38dc050ade",
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    "14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628",
    "6a208efac504974e1bdfe075584fa1dc49db0a4d18ca1ceaa2d45e65934a02e4",
    "8e904fbeef2a6180ffc533e9b636afd14282af7510e421a9cb381d978302acd9",
    "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0",
    "e87308ef35aed4483f860cc6db4872d600c836cf15dc87f946267fd1ec1d641c",
];

pub(super) fn trusted(record: &[u8]) -> bool {
    record.len() == BETA2.len() * 32
        && BETA2
            .iter()
            .zip(record.chunks_exact(32))
            .all(|(hex, bytes)| {
                hex.as_bytes()
                    .chunks_exact(2)
                    .zip(bytes)
                    .all(|(pair, byte)| {
                        fn digit(c: u8) -> u8 {
                            match c {
                                b'0'..=b'9' => c - b'0',
                                b'a'..=b'f' => c - b'a' + 10,
                                _ => 255,
                            }
                        }
                        digit(pair[0]) * 16 + digit(pair[1]) == *byte
                    })
            })
}
