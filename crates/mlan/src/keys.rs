//! Key file generation for `mlan genkey`.
//!
//! The key file holds the two seeds that reproduce this node's key
//! material; the command also prints the public halves that peers put
//! in their configuration. See `docs/CONFIGURATION.md`.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::Context;

use mlan_core::crypto::NodeSecrets;

/// Generate key material, write the key file, and return the public
/// halves for the peer stanza.
pub fn generate(output: &Path) -> anyhow::Result<PublicParts> {
    let secrets = NodeSecrets::generate();
    let contents = format!(
        "ed25519 = \"{}\"\nmlkem = \"{}\"\n",
        hex::encode(secrets.signing_seed()),
        hex::encode(secrets.kem_seed())
    );
    if output
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty())
    {
        // Only create the directory when the path names one.
        fs::create_dir_all(output.parent().unwrap())
            .with_context(|| format!("creating {}", output.display()))?;
    }
    fs::write(output, contents).with_context(|| format!("writing {}", output.display()))?;
    restrict_permissions(output)?;
    Ok(PublicParts {
        identity: hex::encode(secrets.identity()),
        kem: hex::encode(secrets.kem_public()),
    })
}

/// The public halves a peer needs in its configuration.
#[derive(Debug)]
pub struct PublicParts {
    /// The Ed25519 public key in hex: the peer list `id`.
    pub identity: String,
    /// The ML-KEM-768 encapsulation key in hex: the peer list `kem`.
    pub kem: String,
}

impl PublicParts {
    /// Write the peer stanza for another node's configuration.
    pub fn print_peer_stanza(&self) -> std::io::Result<()> {
        let mut out = std::io::stdout().lock();
        writeln!(out, "# peer stanza for this node:")?;
        writeln!(out, "[[peers]]")?;
        writeln!(out, "id = \"{}\"", self.identity)?;
        writeln!(out, "kem = \"{}\"", self.kem)?;
        writeln!(out, "endpoint = \"underlay-address-of-this-node:port\"")?;
        Ok(())
    }
}

/// Make the key file readable by its owner only, where the platform
/// supports it.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn restrict_permissions(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("permissions of {}", path.display()))?;
    }
    // The platforms without permission bits keep the file under the
    // account's own directories, whose ACLs carry the restriction.
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
