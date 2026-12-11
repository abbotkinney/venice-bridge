//! Adapters from Venice Bridge's native state machines into the RP13E R-LINK boundary.
//! The platform BLE host still owns GATT and must execute each returned action in order.
use crate::{meshcore::{McAction,McConfig,McEvent,McLink,McSendError,McState,MAX_DATAGRAM},node_link::{Action,Config,NodeLink,SendError,State,MAX_PAYLOAD},wire};
use rlink_core::adapter::AdapterCapabilities;
use rlink_core::adapters::{BoundaryError,GatewayBoundary,InboundEvent,OutboundRequest,PacketBoundary};
use std::time::{SystemTime,UNIX_EPOCH};

fn now_ms()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64}
fn validate_request(r:&OutboundRequest)->Result<(),BoundaryError>{if r.authorization_id.trim().is_empty()||r.expires_at_ms<=now_ms(){return Err(BoundaryError::Unauthorized)}Ok(())}

pub struct MeshtasticAdapterConfig{pub interface_id:u32,pub config:Config,pub id_seed:u32,pub channel_id:String,pub channel_label:String,pub preset:String}
pub struct MeshtasticRLinkAdapter{link:NodeLink,interface_id:u32,channel_id:String,channel_label:String,preset:String,want_ack:bool}
impl MeshtasticRLinkAdapter{
 pub fn new(c:MeshtasticAdapterConfig)->Self{let want_ack=c.config.want_ack;Self{link:NodeLink::new(c.config,c.id_seed),interface_id:c.interface_id,channel_id:c.channel_id,channel_label:c.channel_label,preset:c.preset,want_ack}}
 pub fn connected(&mut self){self.link.connected()}
 pub fn mtu_set(&mut self){self.link.mtu_set()}
 pub fn from_radio(&mut self,b:&[u8]){self.link.from_radio(b)}
 pub fn from_num(&mut self,n:u32){self.link.from_num(n)}
 pub fn disconnected(&mut self){self.link.disconnected()}
 pub fn next_action(&mut self)->Option<Action>{self.link.pop_action()}
 pub fn state(&self)->State{self.link.state()}
 pub fn capabilities(&self)->AdapterCapabilities{AdapterCapabilities{transport_id:1,interface_id:self.interface_id,channel_access_authority:"meshtastic-firmware".into(),adapter_is_channel_access_owner:false,max_payload_bytes:MAX_PAYLOAD as u32,provides_link_ack:self.want_ack,provides_link_retry:self.want_ack,provides_duplicate_filter:true,provides_fragmentation:false,provides_route_selection:false,provides_rssi_snr:false}}
}
impl PacketBoundary for MeshtasticRLinkAdapter{
 fn transport_id(&self)->u16{1}
 fn interface_id(&self)->u32{self.interface_id}
 fn max_payload(&self)->usize{MAX_PAYLOAD}
 fn channel_access_authority(&self)->&'static str{"meshtastic-firmware"}
 fn send(&mut self,destination:&str,channel:&str,payload:&[u8])->Result<String,BoundaryError>{
  if channel!=self.channel_id{return Err(BoundaryError::Unsupported)}
  let id=if destination=="@channel"||destination=="broadcast"{self.link.send(payload)}else{
   let raw=destination.strip_prefix("0x").unwrap_or(destination);
   let node=u32::from_str_radix(raw,16).or_else(|_|destination.parse::<u32>()).map_err(|_|BoundaryError::Unauthorized)?;
   self.link.send_to(node,payload)
  }.map_err(|e|match e{SendError::NotReady=>BoundaryError::NotReady,SendError::TooLong=>BoundaryError::TooLarge})?;
  Ok(format!("meshtastic-packet-{id}"))
 }
}
impl GatewayBoundary for MeshtasticRLinkAdapter{
 fn capabilities(&self)->AdapterCapabilities{MeshtasticRLinkAdapter::capabilities(self)}
 fn receive_events(&mut self)->Result<Vec<InboundEvent>,BoundaryError>{
  let mut out=Vec::new();while let Some(p)=self.link.pop_rx(){out.push(InboundEvent{transport_id:1,interface_id:self.interface_id,source_id:format!("{:08x}",p.from),destination_id:if p.to==wire::BROADCAST{None}else{Some(format!("{:08x}",p.to))},channel_id:self.channel_id.clone(),channel_label:self.channel_label.clone(),preset:self.preset.clone(),received_at_ms:now_ms(),payload:p.payload,rssi_dbm:None,snr_cdb:None,delivery_receipt:false});}Ok(out)
 }
 fn send_authorized(&mut self,r:OutboundRequest)->Result<String,BoundaryError>{validate_request(&r)?;PacketBoundary::send(self,&r.destination_id,&r.channel_id,&r.payload)}
}

pub struct MeshCoreAdapterConfig{pub interface_id:u32,pub config:McConfig,pub channel_label:String,pub preset:String}
pub struct MeshCoreRLinkAdapter{link:McLink,interface_id:u32,channel_index:u8,channel_id:String,channel_label:String,preset:String}
impl MeshCoreRLinkAdapter{
 pub fn new(c:MeshCoreAdapterConfig)->Result<Self,crate::meshcore::McConfigError>{let channel_index=c.config.channel_idx;let channel_id=format!("{}:{}",c.channel_label,channel_index);Ok(Self{link:McLink::new(c.config)?,interface_id:c.interface_id,channel_index,channel_id,channel_label:c.channel_label,preset:c.preset})}
 pub fn connected(&mut self){self.link.connected()}
 pub fn mtu_set(&mut self){self.link.mtu_set()}
 pub fn frame(&mut self,b:&[u8]){self.link.frame(b)}
 pub fn disconnected(&mut self){self.link.disconnected()}
 pub fn next_action(&mut self)->Option<McAction>{self.link.pop_action()}
 pub fn state(&self)->McState{self.link.state()}
 pub fn capabilities(&self)->AdapterCapabilities{AdapterCapabilities{transport_id:10,interface_id:self.interface_id,channel_access_authority:"meshcore-firmware".into(),adapter_is_channel_access_owner:false,max_payload_bytes:MAX_DATAGRAM as u32,provides_link_ack:false,provides_link_retry:false,provides_duplicate_filter:false,provides_fragmentation:false,provides_route_selection:false,provides_rssi_snr:false}}
}
impl PacketBoundary for MeshCoreRLinkAdapter{
 fn transport_id(&self)->u16{10}
 fn interface_id(&self)->u32{self.interface_id}
 fn max_payload(&self)->usize{MAX_DATAGRAM}
 fn channel_access_authority(&self)->&'static str{"meshcore-firmware"}
 fn send(&mut self,destination:&str,channel:&str,payload:&[u8])->Result<String,BoundaryError>{
  if channel!=self.channel_id{return Err(BoundaryError::Unsupported)}
  if destination!="@channel"&&destination!="broadcast"{return Err(BoundaryError::Unsupported)}
  self.link.send(payload).map_err(|e|match e{McSendError::NotReady=>BoundaryError::NotReady,McSendError::TooLong=>BoundaryError::TooLarge})?;
  Ok("meshcore-channel-datagram-queued".into())
 }
}
impl GatewayBoundary for MeshCoreRLinkAdapter{
 fn capabilities(&self)->AdapterCapabilities{MeshCoreRLinkAdapter::capabilities(self)}
 fn receive_events(&mut self)->Result<Vec<InboundEvent>,BoundaryError>{
  let mut out=Vec::new();while let Some(event)=self.link.pop_event(){if let McEvent::Rx(rx)=event{if rx.channel!=self.channel_index{continue}out.push(InboundEvent{transport_id:10,interface_id:self.interface_id,source_id:"meshcore-channel".into(),destination_id:None,channel_id:self.channel_id.clone(),channel_label:self.channel_label.clone(),preset:self.preset.clone(),received_at_ms:now_ms(),payload:rx.payload,rssi_dbm:None,snr_cdb:Some((rx.snr_db*100.0).round() as i16),delivery_receipt:false});}}Ok(out)
 }
 fn send_authorized(&mut self,r:OutboundRequest)->Result<String,BoundaryError>{validate_request(&r)?;PacketBoundary::send(self,&r.destination_id,&r.channel_id,&r.payload)}
}

#[cfg(test)]mod tests{
 use super::*;
 fn meshtastic()->MeshtasticRLinkAdapter{MeshtasticRLinkAdapter::new(MeshtasticAdapterConfig{interface_id:7,config:Config{portnum:300,channel:0,hop_limit:3,want_ack:true,config_id:77},id_seed:100,channel_id:"primary".into(),channel_label:"Primary".into(),preset:"LONG_FAST".into()})}
 fn ready(a:&mut MeshtasticRLinkAdapter){a.connected();let _=a.next_action();a.mtu_set();let _=a.next_action();let _=a.next_action();a.from_radio(&[0x38,77]);}
 #[test]fn meshtastic_gateway_boundary_sends_broadcast_and_unicast(){let mut a=meshtastic();ready(&mut a);let r=OutboundRequest{destination_id:"11223344".into(),channel_id:"primary".into(),payload:b"hello".to_vec(),authorization_id:"policy".into(),expires_at_ms:u64::MAX};assert_eq!(a.send_authorized(r).unwrap(),"meshtastic-packet-100");}
 #[test]fn meshtastic_boundary_rejects_expired_or_unidentified_request(){let mut a=meshtastic();let r=OutboundRequest{destination_id:"@channel".into(),channel_id:"primary".into(),payload:b"x".to_vec(),authorization_id:"".into(),expires_at_ms:u64::MAX};assert_eq!(a.send_authorized(r),Err(BoundaryError::Unauthorized));}
 #[test]fn meshcore_boundary_is_channel_broadcast_only(){let mut a=MeshCoreRLinkAdapter::new(MeshCoreAdapterConfig{interface_id:8,config:McConfig{app_name:"rlink".into(),channel_idx:0,channel_name:"community".into(),channel_secret:None,data_type:0xff42},channel_label:"community".into(),preset:"MESHCORE_CHANNEL".into()}).unwrap();assert_eq!(PacketBoundary::send(&mut a,"peer-1","community:0",b"x"),Err(BoundaryError::Unsupported));assert_eq!(PacketBoundary::send(&mut a,"@channel","community:0",b"x"),Err(BoundaryError::NotReady));}
}
