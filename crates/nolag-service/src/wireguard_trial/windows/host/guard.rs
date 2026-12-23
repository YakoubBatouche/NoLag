//! Only the pinned manual trial may create durable blocks. No permits.
use std::{net::Ipv4Addr,os::windows::ffi::OsStrExt,ptr::{null,null_mut},path::Path};
use windows_sys::{core::GUID,Win32::{Foundation::HANDLE,NetworkManagement::WindowsFilteringPlatform::*}};
use sha2::{Digest,Sha256};
use crate::league_profile::Profile;
include!("filters.rs");

fn keys(bytes:&[u8])->[GUID;4] {
    [0,1,2,3].map(|n|{
        let hash=Sha256::new().chain_update(b"NoLag destination guard v1").chain_update([n]).chain_update(bytes).finalize();
        GUID::from_u128(u128::from_be_bytes(hash[..16].try_into().unwrap()))
    })
}
fn marker()->std::path::PathBuf {Path::new(super::PROFILE).with_file_name("guard.pending")}

pub(super) fn arm(bytes:&[u8],p:&Profile)->Option<std::fs::File>{
    let m=p.manual.as_ref()?;
    let path=Path::new(&m.path);
    let held=super::pinned(path,m.digest,512<<20)?;
    if !super::monitor::league_socket(p.pid,p.client_port,Some(&m.path)){return None;}
    let ids=keys(bytes);
    let engine=Engine::open();
    if ids.iter().any(|id|engine.present(id)){return None;}
    let mut file=std::fs::File::create_new(marker()).ok()?;
    std::io::Write::write_all(&mut file,&Sha256::digest(bytes)).ok()?;
    file.sync_all().ok()?;
    install(*p.target.ip(),&engine,&ids,p.target.port(),path,p.client_port);
    verify(&ids);
    Some(held)
}

pub(super) fn held(bytes:&[u8]) {verify(&keys(bytes));}

// Caller has verified SCM stopped and the original network snapshot restored.
pub(super) fn release(bytes:&[u8])->bool {
    std::panic::catch_unwind(||{
        let path=marker();
        if matches!(path.try_exists(),Ok(false)){return true;}
        if std::fs::read(&path).ok().as_deref()!=Some(&Sha256::digest(bytes)[..]) {return false;}
        let ids=keys(bytes);
        let e=Engine::open();
        if ids.iter().any(|id|e.present(id)){remove(&ids);}
        std::fs::remove_file(path).is_ok()
    }).unwrap_or(false)
}

#[test]
fn disjoint_guard_ids(){
    let a=keys(b"first");
    let b=keys(b"second");
    for (i,k) in a.iter().enumerate(){
        assert!(a[..i].iter().chain(&b).all(|j|j.data1!=k.data1));
    }
}
