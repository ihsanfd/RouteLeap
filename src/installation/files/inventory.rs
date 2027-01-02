// SPDX-License-Identifier: AGPL-3.0-only
//! Complete signed-off payload inventories, not interchangeable file digests.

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

const V030: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "f682ba2672be773729ca1c5a569552bdbc6a907c11800a954ce1ae3101a9e8fb";
    hashes[1] = "685b8213184257be0ca1a7f0b6658e8d9c887e949189571a431a63a44dc465b8";
    hashes
};

const V032: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "f430011d994d980583ea46425c4f60015262852e0301651d29ee24a6aa8f3c68";
    hashes[1] = "4c47ee99caf7cdb8fd79ddca43e70542dfd0a043d2266bd77ddd2bf436c21e37";
    hashes
};

const V033: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "78ed53848ad2dec8d2f9aa9495dfd35d81e53d3430628f32e8527db4d2770703";
    hashes[1] = "88348064b69f67b3342d1b29e27a0b0adefb68ef53caaa9539219d2d507a1190";
    hashes
};

const V034: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "47dc79f6cb7f99b3fb8afc4a34085e4634c66995ae5807e4056be8080c343b7b";
    hashes[1] = "7dbfd72eb6e525c61c4a5c7c19566ad77c6e30509462e8c76bb8bc7cd309b028";
    hashes
};

const V035: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "a0ca6ec0ab90499ca11cd2c71b5fd9e2fecb46f92ae9a400c9c09a344279833c";
    hashes[1] = "f280536c4db3ab66578a07a310ccd294970a222d8fd47e08895e236e483d70a3";
    hashes
};

const V036: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "2670278c3f8bb764d9043030cd63d4c35644a2978163c2e25dcf0edd2eac519a";
    hashes[1] = "4194f24b93fc305407c556b1b95ebb1690e5f95999a202a5b1ab5656fcb109aa";
    hashes
};

const V037: [&str; 9] = {
    let mut hashes = BETA2;
    hashes[0] = "b0cac31ac90358cea4612c229d10c2a5c9b146ea70e8385734f260fb2aafda57";
    hashes[1] = "0a179dcd1b34ae08fc96648b6257b19b72e715d1880340ebb1625efa2dfd7e7b";
    hashes
};

// The published build remains a separate trust anchor even when a new
// maintenance executable embeds a different build with the same version.
const V038: [&str; 9] = {
    let mut hashes = V037;
    hashes[0] = "fa81c48269450dda28d64807c9637e93e41b20be25c5f75e24426231ba905a32";
    hashes[1] = "044ce6c1c3013fdca5357c1aae22620c6bf8b6eba54a9963840057e2fb46f6dc";
    hashes
};

// The first ten-member desktop build includes its own maintenance launcher.
// Pin the entire ordered inventory, not just the version or the new image.
const V038_DESKTOP: [&str; 10] = [
    "59431ffe138667bfb233ed67fccc935d249407b6246c20e7036292ed6977d90b",
    "f960f0c7e20cdaf25849543cc9f2775ba8686a50b8767df8d912ba3181e8b7be",
    V038[2], V038[3], V038[4], V038[5], V038[6], V038[7], V038[8],
    "2866734e94dd0d0125a8e1a12ccd2f989e0200f29a0818ba7f5928bc266adeec",
];

const V040_DESKTOP: [&str; 10] = {
    let mut hashes = V038_DESKTOP;
    hashes[0] = "9d75f82b07e6b57249e07ff8010aad033d32f0ebfaeaad5f53c757f7111868ea";
    hashes[1] = "f918bc205242384e0565fcd70ecf6e879baa2db553972012c28e2e2426514145";
    hashes[9] = "6db26c66b746f87802d2803825beab3b7bdb8dc7b86db61469b021420c3378d6";
    hashes
};

const V041_DESKTOP: [&str; 10] = {
    let mut hashes = V040_DESKTOP;
    hashes[0] = "abb4dd779560bf383af7dd879d7e1acc42d5634cc027b1005941a84e1c27b016";
    hashes[1] = "7fc7d0db8de158cb767c30f1ec68402b42b75ee80798bbcd55a2c4e930e6c8f9";
    hashes[9] = "16d6364220dbc229c5e471e2eac270650636c657717ac27905b227bab19614e1";
    hashes
};

const V042_DESKTOP: [&str; 10] = {
    let mut hashes = V041_DESKTOP;
    hashes[0] = "808c57eded101c519ef9c3162c6201b26770f1eb9970941259df2fa2f5a3954b";
    hashes[1] = "414343e4b1a6011ae0a5945474a17cb0134988e34379977b3b4415bc1d49f24b";
    hashes[9] = "8e3a1aa6f211436f1ec366dc592d71341610f72a8932142cfc8b096318d9a394";
    hashes
};

// A signed 0.4.3 candidate was installed before the panel revision.
// Its exact receipt permits an in-place update, not arbitrary same-version builds.
const V043_DESKTOP_FIRST: [&str; 10] = {
    let mut hashes = V042_DESKTOP;
    hashes[0] = "a6a9e3cfee8eb72667ecf12e50d831d1f0c03ac32be3f5e5111facedf89d18d1";
    hashes[1] = "209c49f47ce375b138dbc06ee3438e775d4ede023ebad0bcce0c52ab4c9bb41b";
    hashes[9] = "2f2d81801ac32bc0aab76e64c8356681fa93eeb7f513ce8099ae5f8e936c9707";
    hashes
};

// Published 0.4.3 is a separate complete inventory from the early candidate.
const V043_DESKTOP: [&str; 10] = {
    let mut hashes = V042_DESKTOP;
    hashes[0] = "69f7e09a5b379b0cfd49034ceef8c21d77e644a0a2793f491aa8cb63dab8a2d2";
    hashes[1] = "a3b2befbcbda525481ed1c35ad4b47398ce7cd04ca4b36158d1b0187739fc2ae";
    hashes[9] = "707f570487bd241004cefafe5568d0496fe4d6394df2132294d97b817a9a604d";
    hashes
};

pub(super) const LEGACY_FILES: usize = V038.len();

const PRIOR: &[(&str, &[&str])] = &[
    ("0.4.3", &V043_DESKTOP),
    ("0.4.3", &V043_DESKTOP_FIRST),
    ("0.4.2", &V042_DESKTOP),
    ("0.4.1", &V041_DESKTOP),
    ("0.4.0", &V040_DESKTOP),
    ("0.3.8", &V038_DESKTOP),
    ("0.3.8", &V038),
    ("0.3.7", &V037),
    ("0.3.6", &V036),
    ("0.3.5", &V035),
    ("0.3.4", &V034),
    ("0.3.3", &V033),
    ("0.3.2", &V032),
    ("0.3.0", &V030),
    ("0.3.0-beta.2", &BETA2),
];

pub(super) fn previous(record: &[u8]) -> Option<&'static str> {
    PRIOR
        .iter()
        .find_map(|&(version, hashes)| matches(record, hashes).then_some(version))
}

// Authorizes a close request to a pinned, same-user panel only. It is not
// installation, deletion, launch, service or policy ownership evidence.
pub(super) fn previous_panel(digest: &[u8; 32]) -> bool {
    PRIOR
        .iter()
        .any(|(_, hashes)| matches(digest, &hashes[..1]))
}

fn matches(record: &[u8], hashes: &[&str]) -> bool {
    record.len() == hashes.len() * 32
        && hashes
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
