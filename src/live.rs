//! The private, atomically replaced local index is trusted for policy and
//! selected revisions. Every read still verifies both NDN packets independently.
use super::{Evidence, Object, Policy};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use svs_v3_lab::{
    certificate,
    packet::{generic_name, publication_name},
    stream::slot,
    unix::{fetch_verified, fetch_wire},
};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Live {
    socket: PathBuf,
    view: PathBuf,
    root: String,
    anchor: String,
    boot: u64,
    span: u64,
    allow: Vec<String>,
}

#[derive(Deserialize)]
pub struct View {
    root: String,
    anchor: String,
    boot: u64,
    span: u64,
    revision: u64,
    active: bool,
    members: BTreeSet<String>,
    revoked: BTreeSet<(String, u64)>,
    heads: BTreeMap<String, Head>,
}

#[derive(Deserialize)]
pub struct Head {
    seq: u64,
    pub digest: String,
}

impl View {
    fn check(&self, role: &str, seq: u64) -> Result<u64> {
        let id = slot(seq, self.span)?;
        if !self.active
            || !self.members.contains(role)
            || self.revoked.contains(&(role.to_string(), id))
        {
            return Err("publisher or generation denied");
        }
        Ok(id)
    }
    pub fn head(&self, role: &str) -> Result<&Head> {
        let h = self.heads.get(role).ok_or("no verified data")?;
        self.check(role, h.seq)?;
        Ok(h)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Live {
    pub fn catalog(&self) -> Result<Policy> {
        if !self.view.is_absolute()
            || self.allow.len() > 32
            || !(2..=1_000_000).contains(&self.span)
        {
            return Err("invalid live configuration");
        }
        generic_name(&self.root)?;
        let policy = Policy {
            socket: self.socket.clone(),
            objects: self
                .allow
                .iter()
                .map(|role| Object {
                    id: role.clone(),
                    name: format!("{}/{role}/latest", self.root),
                    key_name: format!("{}/KEY/authority", self.root),
                    public_key: self.anchor.clone(),
                    packet_sha256: None,
                })
                .collect(),
        };
        policy.check()?;
        Ok(policy)
    }

    pub fn current(&self) -> Result<View> {
        let raw = fs::read(&self.view).map_err(|_| "peer index unavailable")?;
        let v: View = serde_json::from_slice(&raw).map_err(|_| "invalid peer index")?;
        if v.root != self.root
            || v.anchor != self.anchor
            || v.boot != self.boot
            || v.span != self.span
        {
            return Err("incorrect peer index binding");
        }
        Ok(v)
    }

    pub async fn fetch(&self, obj: &Object) -> Result<Evidence> {
        let role = &obj.id;
        let view = self.current()?;
        let head = view.head(role)?;
        let seq = head.seq;
        let id = slot(seq, self.span)?;
        let root = &self.root;
        let identity = format!("{root}/{role}");
        let group = format!("{root}/samples");
        let name = publication_name(
            &generic_name(&identity)?,
            &generic_name(&group)?,
            self.boot,
            seq,
        )?;
        let cert_name = certificate::name(root, role, id)?;
        let wire = fetch_wire(&self.socket, &cert_name).await?;
        let cert = certificate::verify(&wire, root, role, id, &obj.pin()?, now())?;
        let packet = fetch_verified(
            &self.socket,
            &name,
            &certificate::key(root, role, id)?,
            cert.pin(now())?,
        )
        .await?;
        let digest = hex::encode(Sha256::digest(&packet.wire));
        if digest != head.digest {
            return Err("inconsistent signed revision");
        }
        // Re-check after both network waits. A newer reading is permitted,
        // but a policy change requires the caller to request a fresh snapshot.
        let after = self.current()?;
        after.check(role, seq)?;
        if after.revision != view.revision || after.head(role)?.seq < seq {
            return Err("peer view changed");
        }
        Ok(Evidence {
            name: format!("{identity}{group}/t={}/seq={seq}", self.boot),
            key_name: format!("{identity}/KEY/{id}"),
            public_key_sha256: hex::encode(Sha256::digest(cert.pin(now())?)),
            packet_sha256: digest,
            untrusted_text: String::from_utf8(packet.content.to_vec())
                .map_err(|_| "expected UTF-8 content")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn removed_members_and_revoked_heads_are_never_listed() {
        let mut view: View = serde_json::from_value(json!({
            "root":"/trial","boot":1,"span":8,"anchor":"01".repeat(32),"revision":3,
            "active":true,"members":["a","b"],"revoked":[["a",2]],"heads":{
                "a":{"seq":9,"digest":"ab".repeat(32)},"c":{"seq":1,"digest":"cd".repeat(32)}
            }
        }))
        .unwrap();
        for role in ["a", "b", "c"] {
            assert!(view.head(role).is_err());
        }
        view.heads.get_mut("a").unwrap().seq = 8;
        assert!(view.head("a").is_ok());
        view.active = false;
        assert!(view.head("a").is_err());
    }
}
