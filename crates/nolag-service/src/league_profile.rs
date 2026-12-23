//! Offline, single-use game profile preflight. Never passed to the private echo worker.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Read, net::SocketAddrV4, time::{SystemTime, UNIX_EPOCH}};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    #[serde(default)]
    pub(crate) manual: Option<Manual>,
    game: String,
    region: String,
    pub(crate) relay: SocketAddrV4,
    pub(crate) server_key: [u8;32],
    pub(crate) executable: [u8;32],
    pub(crate) tool: [u8;32],
    pub(crate) pid: u32,
    pub(crate) target: SocketAddrV4,
    pub(crate) client_port: u16,
    observed_at: u64,
    pub(crate) expires_at: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manual {
    pub(crate) path: String,
    pub(crate) digest: [u8;32],
    accept_shared_ip_block: bool,
}

fn public(addr: SocketAddrV4) -> bool {
    let ip = addr.ip();
    let [a,b,c,_] = ip.octets();
    addr.port() >= 1024 && !ip.is_private() && !ip.is_documentation()
        && !ip.is_link_local() && !ip.is_loopback() && a != 0 && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
        && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
}

// The operator pins the exact approved bytes after verifying the live UDP tuple,
// source process, public keys and relay. Never accept a pin from the desktop.
fn validated(bytes: &[u8], pin: &str, now:u64) -> Option<Profile> {
    if bytes.len()>2048 || format!("{:x}",Sha256::digest(bytes)) != pin {return None;}
    let p:Profile=serde_json::from_slice(bytes).ok()?;
    if p.game != crate::RELEASE_GAME || p.region!="stockholm" || !public(p.target) || !public(p.relay)
        || p.relay.ip()==p.target.ip() || p.relay.port()!=4434 || p.client_port<1024
        || p.pid==0 || p.server_key==[0;32] || p.executable==[0;32] || p.tool==[0;32]
        || now.checked_sub(p.observed_at)? > 60 || p.expires_at<=now
        || p.expires_at.checked_sub(p.observed_at)? > 900 {return None;}
    if let Some(m)=&p.manual {
        let path=std::path::Path::new(&m.path);
        if !m.accept_shared_ip_block || m.digest==[0;32] || !path.is_absolute()
            || !matches!(path.components().next(),Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(),std::path::Prefix::Disk(_)))
            || !m.path.ends_with(r"\Game\League of Legends.exe")
            || m.path.chars().any(char::is_control) || m.path.contains("..")
            || m.path.matches(':').count()!=1 {return None;}
    }
    Some(p)
}

pub(crate) fn recovery(bytes:&[u8])->Option<Profile> {
    if bytes.len()>2048 {return None;}
    let p:Profile=serde_json::from_slice(bytes).ok()?;
    validated(bytes,option_env!("NOLAG_LEAGUE_PROFILE_SHA256")?,p.observed_at)
}

pub(crate) fn approved(bytes:&[u8])->Option<Profile> {
    validated(bytes, option_env!("NOLAG_LEAGUE_PROFILE_SHA256")?,
        SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub fn check(input: impl Read) -> bool {
    let Some(pin)=option_env!("NOLAG_LEAGUE_PROFILE_SHA256") else{return false};
    let mut bytes=Vec::new();
    if input.take(2049).read_to_end(&mut bytes).is_err(){return false;}
    let Ok(time)=SystemTime::now().duration_since(UNIX_EPOCH) else{return false};
    validated(&bytes,pin,time.as_secs()).is_some_and(|p|
        p.expires_at.saturating_sub(time.as_secs())>630 &&
        crate::wireguard_trial::windows::host::provision::verify_tools(&p))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn league_profile_scope(){
        let mut p=Profile{manual:None,game:crate::RELEASE_GAME.into(),region:"stockholm".into(),relay:"11.10.10.1:4434".parse().unwrap(),
            server_key:[1;32],pid:10,executable:[2;32],tool:[3;32],target:"11.10.10.2:5000".parse().unwrap(),
            client_port:6000,observed_at:100,expires_at:1000};
        let encode=|p:&Profile|serde_json::to_vec(p).unwrap();
        let valid=|p:&Profile,t|{let b=encode(p);validated(&b,&format!("{:x}",Sha256::digest(&b)),t).is_some()};
        assert!(valid(&p,160));
        for t in [99,161,1000]{assert!(!valid(&p,t));}
        let pin=format!("{:x}",Sha256::digest(encode(&p)));
        p.manual=Some(Manual{path:r"C:\Fixture\Game\League of Legends.exe".into(),digest:[4;32],accept_shared_ip_block:false});
        assert!(!valid(&p,100));
        p.manual.as_mut().unwrap().accept_shared_ip_block=true;
        assert!(valid(&p,100));
        assert!(validated(&encode(&p),&pin,100).is_none());
        p.manual.as_mut().unwrap().path=r"\\server\Game\League of Legends.exe".into();
        assert!(!valid(&p,100));
        p.manual=None;
        p.client_port+=1;
        assert!(validated(&encode(&p),&pin,100).is_none());
        for bad in ["10.0.0.1:5000","11.10.10.1:5000","127.0.0.1:5000","0.0.0.0:5000","224.0.0.1:5000","11.10.10.2:53"] {
            p.target=bad.parse().unwrap(); assert!(!valid(&p,100));
        }
    }
}