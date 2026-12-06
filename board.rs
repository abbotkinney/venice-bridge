//! BeachBoard application events carried by broadcast T_BOARD frames.
//! Each action is an immutable frame with its own mesh event ID.

use crate::mesh::{build, parse, Mesh, T_BOARD, TTL};
use std::collections::{BTreeMap, BTreeSet};

const VERSION: u8 = 1;
const MAX_TITLE: usize = 120;
const MAX_BODY: usize = 2048;
const MAX_EVENTS_SCAN: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardEvent {
    Post { category: u8, created: i64, handle: u32, title: String, body: String },
    Vote { target: u64, actor: [u8; 16], value: i8 },
    Reply { target: u64, created: i64, handle: u32, body: String },
    Resolve { target: u64, status: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardRecord {
    pub event_id: u64,
    pub event: BoardEvent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardError {
    TooLarge,
    InvalidVersion,
    InvalidKind,
    Truncated,
    InvalidUtf8,
    InvalidValue,
    InvalidFrame,
}
impl std::fmt::Display for BoardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for BoardError {}

fn put_u32(out: &mut Vec<u8>, n: u32) { out.extend_from_slice(&n.to_be_bytes()); }
fn put_u64(out: &mut Vec<u8>, n: u64) { out.extend_from_slice(&n.to_be_bytes()); }
fn put_i64(out: &mut Vec<u8>, n: i64) { out.extend_from_slice(&n.to_be_bytes()); }
fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], BoardError> {
    let end = p.checked_add(n).ok_or(BoardError::Truncated)?;
    let v = b.get(*p..end).ok_or(BoardError::Truncated)?;
    *p = end;
    Ok(v)
}
fn read_u32(b: &[u8], p: &mut usize) -> Result<u32, BoardError> { Ok(u32::from_be_bytes(take(b,p,4)?.try_into().map_err(|_| BoardError::Truncated)?)) }
fn read_u64(b: &[u8], p: &mut usize) -> Result<u64, BoardError> { Ok(u64::from_be_bytes(take(b,p,8)?.try_into().map_err(|_| BoardError::Truncated)?)) }
fn read_i64(b: &[u8], p: &mut usize) -> Result<i64, BoardError> { Ok(i64::from_be_bytes(take(b,p,8)?.try_into().map_err(|_| BoardError::Truncated)?)) }
fn put_string(out: &mut Vec<u8>, s: &str, max: usize) -> Result<(), BoardError> {
    let bytes=s.as_bytes();
    if bytes.len()>max || bytes.len()>u16::MAX as usize { return Err(BoardError::TooLarge); }
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes()); out.extend_from_slice(bytes); Ok(())
}
fn read_string(b: &[u8], p: &mut usize, max: usize) -> Result<String, BoardError> {
    let n=u16::from_be_bytes(take(b,p,2)?.try_into().map_err(|_| BoardError::Truncated)?) as usize;
    if n>max { return Err(BoardError::TooLarge); }
    String::from_utf8(take(b,p,n)?.to_vec()).map_err(|_| BoardError::InvalidUtf8)
}

pub fn encode(event: &BoardEvent) -> Result<Vec<u8>, BoardError> {
    let mut out=vec![VERSION];
    match event {
        BoardEvent::Post{category,created,handle,title,body} => {
            if *category>3 { return Err(BoardError::InvalidValue); }
            out.push(0); out.push(*category); put_i64(&mut out,*created); put_u32(&mut out,*handle);
            put_string(&mut out,title,MAX_TITLE)?; put_string(&mut out,body,MAX_BODY)?;
        }
        BoardEvent::Vote{target,actor,value} => {
            if !matches!(*value,-1|1) { return Err(BoardError::InvalidValue); }
            out.push(1); put_u64(&mut out,*target); out.extend_from_slice(actor); out.push(*value as u8);
        }
        BoardEvent::Reply{target,created,handle,body} => {
            out.push(2); put_u64(&mut out,*target); put_i64(&mut out,*created); put_u32(&mut out,*handle);
            put_string(&mut out,body,MAX_BODY)?;
        }
        BoardEvent::Resolve{target,status} => {
            if *status>2 { return Err(BoardError::InvalidValue); }
            out.push(3); put_u64(&mut out,*target); out.push(*status);
        }
    }
    if out.len()>1024 { return Err(BoardError::TooLarge); }
    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<BoardEvent, BoardError> {
    if bytes.len()>1024 { return Err(BoardError::TooLarge); }
    let mut p=0;
    if take(bytes,&mut p,1)?[0]!=VERSION { return Err(BoardError::InvalidVersion); }
    let kind=take(bytes,&mut p,1)?[0];
    let event=match kind {
        0 => {
            let category=take(bytes,&mut p,1)?[0]; if category>3{return Err(BoardError::InvalidValue);}
            BoardEvent::Post{category,created:read_i64(bytes,&mut p)?,handle:read_u32(bytes,&mut p)?,title:read_string(bytes,&mut p,MAX_TITLE)?,body:read_string(bytes,&mut p,MAX_BODY)?}
        }
        1 => {
            let target=read_u64(bytes,&mut p)?;
            let actor=take(bytes,&mut p,16)?.try_into().map_err(|_|BoardError::Truncated)?;
            let value=take(bytes,&mut p,1)?[0] as i8; if !matches!(value,-1|1){return Err(BoardError::InvalidValue);}
            BoardEvent::Vote{target,actor,value}
        }
        2 => BoardEvent::Reply{target:read_u64(bytes,&mut p)?,created:read_i64(bytes,&mut p)?,handle:read_u32(bytes,&mut p)?,body:read_string(bytes,&mut p,MAX_BODY)?},
        3 => { let target=read_u64(bytes,&mut p)?; let status=take(bytes,&mut p,1)?[0]; if status>2{return Err(BoardError::InvalidValue);} BoardEvent::Resolve{target,status} }
        _ => return Err(BoardError::InvalidKind),
    };
    if p!=bytes.len(){return Err(BoardError::InvalidValue);}
    Ok(event)
}

/// Originates one immutable BeachBoard event. Caller supplies a unique 56-bit frame ID.
pub fn publish(mesh: &mut Mesh, event_id: u64, event: &BoardEvent) -> Result<(), BoardError> {
    if event_id==0 || event_id >= (1u64<<56) { return Err(BoardError::InvalidValue); }
    let payload=encode(event)?;
    let frame=build(T_BOARD,0,TTL,event_id,0,&payload);
    mesh.send_local(&frame);
    Ok(())
}

/// A deterministic local projection. Orphan replies are retained in pending_replies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Feed {
    pub posts: Vec<BoardRecord>,
    pub pending_replies: Vec<BoardRecord>,
    pub replies: BTreeMap<u64, Vec<BoardRecord>>,
    pub votes: BTreeMap<u64, i32>,
    pub resolutions: BTreeMap<u64, u8>,
}
impl Feed {
    pub fn from_mesh(mesh: &Mesh) -> Self {
        let mut records=Vec::new();
        for id in mesh.stored_ids(MAX_EVENTS_SCAN) {
            if let Some(frame)=mesh.stored_frame(id) {
                if let Some(parsed)=parse(&frame) {
                    if parsed.ftype==T_BOARD {
                        if let Ok(event)=decode(parsed.payload) { records.push(BoardRecord{event_id:id,event}); }
                    }
                }
            }
        }
        records.sort_by_key(|r| r.event_id);
        let post_ids:BTreeSet<u64>=records.iter().filter_map(|r|matches!(&r.event,BoardEvent::Post{..}).then_some(r.event_id)).collect();
        let mut feed=Feed::default();
        let mut seen_votes=BTreeSet::new();
        for record in records {
            match record.event.clone() {
                BoardEvent::Post{..} => feed.posts.push(record),
                BoardEvent::Vote{target,actor,value} if post_ids.contains(&target) => {
                    if seen_votes.insert((target,actor)) { *feed.votes.entry(target).or_insert(0)+=value as i32; }
                }
                BoardEvent::Reply{target,..} => {
                    if post_ids.contains(&target) { feed.replies.entry(target).or_default().push(record); }
                    else { feed.pending_replies.push(record); }
                }
                BoardEvent::Resolve{target,status} if post_ids.contains(&target) => { feed.resolutions.insert(target,status); }
                _ => {}
            }
        }
        feed.posts.sort_by(|a,b| {
            let ta=match &a.event {BoardEvent::Post{created,..}=>*created,_=>0};
            let tb=match &b.event {BoardEvent::Post{created,..}=>*created,_=>0};
            tb.cmp(&ta).then_with(||b.event_id.cmp(&a.event_id))
        });
        feed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::Mesh;

    #[test] fn codec_roundtrips_all_event_kinds() {
        let events=vec![
            BoardEvent::Post{category:1,created:42,handle:7,title:"Free wheels".into(),body:"Venice".into()},
            BoardEvent::Vote{target:10,actor:[3;16],value:1},
            BoardEvent::Reply{target:10,created:43,handle:8,body:"Interested".into()},
            BoardEvent::Resolve{target:10,status:1},
        ];
        for e in events { assert_eq!(decode(&encode(&e).unwrap()).unwrap(),e); }
    }
    #[test] fn malformed_and_oversized_payloads_rejected() {
        assert_eq!(decode(&[1,0]),Err(BoardError::Truncated));
        assert_eq!(decode(&[1,9]),Err(BoardError::InvalidKind));
        assert_eq!(encode(&BoardEvent::Post{category:0,created:0,handle:0,title:"x".repeat(121),body:String::new()}),Err(BoardError::TooLarge));
    }
    #[test] fn distinct_events_gossip_and_materialize_feed() {
        let mut a=Mesh::default(); let mut b=Mesh::default();
        a.peer_up(2); b.peer_up(1);
        let post=BoardEvent::Post{category:0,created:100,handle:4,title:"Free wheels".into(),body:"Pick up".into()};
        publish(&mut a,100,&post).unwrap();
        let frame=a.stored_frame(100).unwrap(); b.on_frame(1,&frame);
        let vote=BoardEvent::Vote{target:100,actor:[8;16],value:1};
        publish(&mut a,101,&vote).unwrap();
        let frame=a.stored_frame(101).unwrap(); b.on_frame(1,&frame);
        let reply=BoardEvent::Reply{target:100,created:101,handle:9,body:"Still there?".into()};
        publish(&mut a,102,&reply).unwrap();
        let frame=a.stored_frame(102).unwrap(); b.on_frame(1,&frame);
        let feed=Feed::from_mesh(&b);
        assert_eq!(feed.posts.len(),1);
        assert_eq!(feed.votes.get(&100),Some(&1));
        assert_eq!(feed.replies.get(&100).unwrap().len(),1);
    }
    #[test] fn orphan_reply_is_not_discarded() {
        let mut mesh=Mesh::default();
        publish(&mut mesh,2,&BoardEvent::Reply{target:1,created:1,handle:2,body:"early".into()}).unwrap();
        assert_eq!(Feed::from_mesh(&mesh).pending_replies.len(),1);
        publish(&mut mesh,1,&BoardEvent::Post{category:0,created:0,handle:1,title:"p".into(),body:"b".into()}).unwrap();
        let feed=Feed::from_mesh(&mesh);
        assert_eq!(feed.replies.get(&1).unwrap().len(),1);
        assert!(feed.pending_replies.is_empty());
    }
    #[test] fn duplicate_vote_event_is_deduped_by_mesh_id_and_actor() {
        let mut mesh=Mesh::default();
        publish(&mut mesh,1,&BoardEvent::Post{category:0,created:1,handle:1,title:"p".into(),body:"b".into()}).unwrap();
        publish(&mut mesh,2,&BoardEvent::Vote{target:1,actor:[9;16],value:1}).unwrap();
        publish(&mut mesh,3,&BoardEvent::Vote{target:1,actor:[9;16],value:1}).unwrap();
        assert_eq!(Feed::from_mesh(&mesh).votes.get(&1),Some(&1));
    }
}
