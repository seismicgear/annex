//! Versioned inner voice frame. Every byte below is covered by SFrame and SRTP.
use protected_webrtc::security::payload::{MediaProtection,MediaProtectionEntry,MediaProtectionPlan,MediaSender};
use crate::error::VoiceError;

pub const LABEL:&str="annex-protected-voice-v1";
pub const HEADER:usize=28;
pub const MAX_ENCODED_FRAME:usize=8*1024*1024;
pub const CLIENT_SSRC:[u32;3]=[0x41584301,0x41584302,0x41584303];
pub const SERVER_SSRC:[u32;3]=[0x41585301,0x41585302,0x41585303];
fn refused()->VoiceError{VoiceError::WebRtc("protected voice frame refused".into())}

/// Six fixed encoded-frame entries. Attribution and presentation timing are
/// inside the protected prefix; each destination assigns unique RTP timestamps.
pub fn plan()->Result<MediaProtectionPlan,VoiceError>{
    let mut entries=Vec::with_capacity(6);
    for(sender,ssrcs)in[(MediaSender::Client,CLIENT_SSRC),(MediaSender::Server,SERVER_SSRC)]{
        for(index,(track,codec))in[("microphone","audio/opus"),("camera","video/vp8"),("screen","video/vp8")].into_iter().enumerate(){
            entries.push(MediaProtectionEntry{sender,stream_id:"annex-voice".into(),track_id:track.into(),ssrc:ssrcs[index],codec:codec.into(),mode:MediaProtection::EncodedFrame});
        }
    }
    MediaProtectionPlan::new(entries).map_err(|_|refused())
}

pub struct Frame<'a>{pub kind:u8,pub generation:u64,pub sender:&'a str,pub timestamp_us:u64,pub duration_us:u32,pub key_frame:bool,pub encoded:&'a[u8]}
impl<'a> Frame<'a>{
    pub fn parse(bytes:&'a[u8])->Result<Self,VoiceError>{
        if bytes.len()<HEADER||bytes.len()>MAX_ENCODED_FRAME+HEADER+256||bytes[0]!=1||bytes[1]>2||bytes[24]>1||bytes[25..28]!=[0,0,0]{return Err(refused());}
        let length=u16::from_be_bytes(bytes[2..4].try_into().map_err(|_|refused())?)as usize;
        if length==0||length>256||bytes.len()<=HEADER+length{return Err(refused());}
        let sender=std::str::from_utf8(&bytes[HEADER..HEADER+length]).map_err(|_|refused())?;
        if sender.chars().any(char::is_control){return Err(refused());}
        let value=Self{kind:bytes[1],generation:u64::from_be_bytes(bytes[4..12].try_into().map_err(|_|refused())?),
            sender,timestamp_us:u64::from_be_bytes(bytes[12..20].try_into().map_err(|_|refused())?),
            duration_us:u32::from_be_bytes(bytes[20..24].try_into().map_err(|_|refused())?),key_frame:bytes[24]==1,encoded:&bytes[HEADER+length..]};
        if value.generation==0||value.timestamp_us>9_007_199_254_740_991||value.duration_us==0||value.duration_us>1_000_000||value.encoded.len()>MAX_ENCODED_FRAME
            ||value.kind==0&&(value.encoded.len()>16_384||value.duration_us>120_000||!value.key_frame){return Err(refused());}Ok(value)
    }
    pub fn encode(&self)->Result<Vec<u8>,VoiceError>{
        if self.sender.len()>256||self.encoded.len()>MAX_ENCODED_FRAME{return Err(refused());}
        let mut bytes=Vec::with_capacity(HEADER+self.sender.len()+self.encoded.len());
        bytes.extend_from_slice(&[1,self.kind]);bytes.extend_from_slice(&(self.sender.len()as u16).to_be_bytes());
        bytes.extend_from_slice(&self.generation.to_be_bytes());bytes.extend_from_slice(&self.timestamp_us.to_be_bytes());bytes.extend_from_slice(&self.duration_us.to_be_bytes());
        bytes.extend_from_slice(&[u8::from(self.key_frame),0,0,0]);bytes.extend_from_slice(self.sender.as_bytes());bytes.extend_from_slice(self.encoded);
        Frame::parse(&bytes)?;Ok(bytes)
    }
}
