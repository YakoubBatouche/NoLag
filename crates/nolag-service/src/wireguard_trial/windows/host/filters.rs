const OWNER:&str="NoLag one-use destination guard\0";

fn check(op:&str, code:u32) {
    assert_eq!(code,0,"{op} returned {code:#010x}");
}

struct Engine(HANDLE);
impl Engine {
    fn open()->Self {

        let mut raw=null_mut();
        // Local BFE, RPC_C_AUTHN_WINNT, caller token, non-dynamic session.
        unsafe {check("open BFE",FwpmEngineOpen0(null(),10,null(),null(),&mut raw))}
        Self(raw)
    }
    fn transaction(&self, f:impl FnOnce()) {
        unsafe {check("begin",FwpmTransactionBegin0(self.0,0))}
        // On panic the engine handle is dropped and aborts the transaction.
        f();
        unsafe {check("commit",FwpmTransactionCommit0(self.0))}
    }
    fn present(&self,k:&GUID)->bool {
        let mut ptr=null_mut();
        unsafe {
            let code=FwpmFilterGetByKey0(self.0,k,&mut ptr);
            if code==0x80320003 {return false;} // FWP_E_FILTER_NOT_FOUND
            check("read back guard",code);
            // ALE_AUTH_CONNECT does not support a nonzero raw context.
            // Match the pin-derived key, NUL-terminated owner label and block flags.
            let label=(*ptr).displayData.name;
            let owner=!label.is_null() && OWNER.encode_utf16().enumerate()
                .all(|(i,c)|*label.add(i)==c);
            let expected=owner && (*ptr).action.r#type==FWP_ACTION_BLOCK &&
                (*ptr).flags & FWPM_FILTER_FLAG_PERSISTENT != 0;
            FwpmFreeMemory0((&mut ptr as *mut *mut FWPM_FILTER0).cast());
            assert!(expected);
        }
        true
    }
}
impl Drop for Engine {
    fn drop(&mut self){unsafe{FwpmEngineClose0(self.0);}}
}

fn condition(key:GUID,ty:FWP_DATA_TYPE)->FWPM_FILTER_CONDITION0 {
    let mut c=FWPM_FILTER_CONDITION0::default();
    c.fieldKey=key;
    c.matchType=FWP_MATCH_EQUAL;
    c.conditionValue.r#type=ty;
    c
}

fn apply(ip:Ipv4Addr,engine:&Engine,key:GUID,port:u16,extra:Option<FWPM_FILTER_CONDITION0>) {
    let mut addr=condition(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_UINT32);
    addr.conditionValue.Anonymous.uint32=u32::from(ip);
    let mut protocol=condition(FWPM_CONDITION_IP_PROTOCOL,FWP_UINT8);
    protocol.conditionValue.Anonymous.uint8=17;
    let mut remote=condition(FWPM_CONDITION_IP_REMOTE_PORT,FWP_UINT16);
    remote.conditionValue.Anonymous.uint16=port;
    let mut conditions=match extra {
        Some(extra)=>vec![addr,protocol,remote,extra],
        None if port==0=>{protocol.matchType=FWP_MATCH_NOT_EQUAL;vec![addr,protocol]},
        None=>{remote.matchType=FWP_MATCH_NOT_EQUAL;vec![addr,protocol,remote]},
    };
    let mut name:Vec<u16>=OWNER.encode_utf16().collect();
    let mut f=FWPM_FILTER0::default();
    f.filterKey=key;
    f.displayData.name=name.as_mut_ptr();
    f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    f.subLayerKey=FWPM_SUBLAYER_UNIVERSAL;
    f.flags=FWPM_FILTER_FLAG_PERSISTENT;
    f.action.r#type=FWP_ACTION_BLOCK;
    f.numFilterConditions=conditions.len() as u32;
    f.filterCondition=conditions.as_mut_ptr();
    // Condition array, name and optional application blob live through the call.
    unsafe {check("add destination block",FwpmFilterAdd0(engine.0,&f,null_mut(),null_mut()))}
}

struct App(*mut FWP_BYTE_BLOB);
impl Drop for App {
    fn drop(&mut self){unsafe{FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast());}}
}

fn install(ip:Ipv4Addr,e:&Engine,keys:&[GUID;4], dst:u16, exe:&std::path::Path, src:u16) {
    assert!(keys.iter().all(|k| !e.present(k)));
    let path:Vec<u16>=exe.as_os_str().encode_wide().chain([0]).collect();
    let mut id=null_mut();
    unsafe {check("get fixture app ID",FwpmGetAppIdFromFileName0(path.as_ptr(),&mut id))}
    let app=App(id);
    let mut identity=condition(FWPM_CONDITION_ALE_APP_ID,FWP_BYTE_BLOB_TYPE);
    identity.matchType=FWP_MATCH_NOT_EQUAL;
    identity.conditionValue.Anonymous.byteBlob=app.0;
    let mut local=condition(FWPM_CONDITION_IP_LOCAL_PORT,FWP_UINT16);
    local.matchType=FWP_MATCH_NOT_EQUAL;
    local.conditionValue.Anonymous.uint16=src;
    e.transaction(|| {
        apply(ip,e,keys[0],dst,Some(identity));
        apply(ip,e,keys[1],dst,Some(local));
        apply(ip,e,keys[2],dst,None);
        apply(ip,e,keys[3],0,None);
    });
}

fn verify(keys:&[GUID;4]) {
    let e=Engine::open();
    assert!(keys.iter().all(|k| e.present(k)));
}

fn remove(keys:&[GUID;4]) {
    let e=Engine::open();
    e.transaction(||for k in keys {
        assert!(e.present(k));
        unsafe{check("delete own guard",FwpmFilterDeleteByKey0(e.0,k))}
    });
    assert!(keys.iter().all(|k| !e.present(k)));
}
