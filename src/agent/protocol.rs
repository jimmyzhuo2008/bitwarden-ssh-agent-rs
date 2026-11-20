use std::io::{self, Read, Write};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

const MAX_AGENT_PACKET_LEN: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct AgentSignRequestPacket {
    pub key_blob: Vec<u8>,
    pub data: Vec<u8>,
    pub flags: u32,
}

pub fn read_packet<R: Read>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof || e.kind() == io::ErrorKind::BrokenPipe => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_PACKET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid SSH agent packet length: {len}"),
        ));
    }

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let msg_type = body[0];
    let payload = body[1..].to_vec();
    Ok(Some((msg_type, payload)))
}

pub fn write_packet<W: Write>(writer: &mut W, msg_type: u8, payload: &[u8]) -> io::Result<()> {
    let total_len = (1 + payload.len()) as u32;
    writer.write_all(&total_len.to_be_bytes())?;
    writer.write_all(&[msg_type])?;
    writer.write_all(payload)?;
    writer.flush()
}

pub fn write_failure<W: Write>(writer: &mut W) -> io::Result<()> {
    write_packet(writer, SSH_AGENT_FAILURE, &[])
}

pub fn encode_identities_answer(identities: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(identities.len() as u32).to_be_bytes());
    for (blob, comment) in identities {
        write_ssh_string(&mut out, blob);
        write_ssh_string(&mut out, comment.as_bytes());
    }
    out
}

pub fn decode_sign_request(mut payload: &[u8]) -> Result<AgentSignRequestPacket, String> {
    let key_blob = read_ssh_string(&mut payload)?.to_vec();
    let data = read_ssh_string(&mut payload)?.to_vec();
    let flags = read_u32(&mut payload)?;
    Ok(AgentSignRequestPacket {
        key_blob,
        data,
        flags,
    })
}

pub fn encode_sign_response(signature_blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + signature_blob.len());
    write_ssh_string(&mut out, signature_blob);
    out
}

pub fn encode_ssh_signature_blob(algorithm: &str, raw_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + algorithm.len() + raw_sig.len());
    write_ssh_string(&mut out, algorithm.as_bytes());
    write_ssh_string(&mut out, raw_sig);
    out
}

/// Attempts to parse an SSH `SSH_MSG_USERAUTH_REQUEST` signed payload (RFC 4252 §7)
/// to extract the target username / service context for the approval popup.
///
/// Format of data signed during publickey auth:
///   string session_identifier
///   byte   SSH_MSG_USERAUTH_REQUEST (50)
///   string user_name
///   string service_name ("ssh-connection")
///   string "publickey"
///   boolean TRUE
///   string public_key_algorithm
///   string public_key_blob
pub fn extract_userauth_target(mut data: &[u8]) -> Option<String> {
    let _session_id = read_ssh_string(&mut data).ok()?;
    let msg_type = *data.first()?;
    data = &data[1..];
    if msg_type != 50 {
        return None;
    }
    let user_bytes = read_ssh_string(&mut data).ok()?;
    let service_bytes = read_ssh_string(&mut data).ok()?;
    let method_bytes = read_ssh_string(&mut data).ok()?;

    let user = std::str::from_utf8(user_bytes).ok()?;
    let service = std::str::from_utf8(service_bytes).ok()?;
    let method = std::str::from_utf8(method_bytes).ok()?;

    if method == "publickey" && !user.is_empty() {
        Some(format!("{user} ({service})"))
    } else {
        None
    }
}

pub fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn read_u32(input: &mut &[u8]) -> Result<u32, String> {
    if input.len() < 4 {
        return Err("Truncated u32 in SSH agent message".to_string());
    }
    let val = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    *input = &input[4..];
    Ok(val)
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = read_u32(input)? as usize;
    if input.len() < len {
        return Err("Truncated string in SSH agent message".to_string());
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_packet_and_sign_request_roundtrip() {
        let mut req_payload = Vec::new();
        write_ssh_string(&mut req_payload, b"pub-blob");
        write_ssh_string(&mut req_payload, b"sign-me");
        req_payload.extend_from_slice(&SSH_AGENT_RSA_SHA2_512.to_be_bytes());

        let mut wire = Vec::new();
        write_packet(&mut wire, SSH_AGENTC_SIGN_REQUEST, &req_payload).unwrap();

        let (msg_type, payload) = read_packet(&mut wire.as_slice()).unwrap().unwrap();
        assert_eq!(msg_type, SSH_AGENTC_SIGN_REQUEST);
        let decoded = decode_sign_request(&payload).unwrap();
        assert_eq!(decoded.key_blob, b"pub-blob");
        assert_eq!(decoded.data, b"sign-me");
        assert_eq!(decoded.flags, SSH_AGENT_RSA_SHA2_512);
    }

    #[test]
    fn extracts_username_from_ssh_userauth_payload() {
        let mut data = Vec::new();
        write_ssh_string(&mut data, b"session-id-32-bytes");
        data.push(50); // SSH_MSG_USERAUTH_REQUEST
        write_ssh_string(&mut data, b"git");
        write_ssh_string(&mut data, b"ssh-connection");
        write_ssh_string(&mut data, b"publickey");
        assert_eq!(
            extract_userauth_target(&data).as_deref(),
            Some("git (ssh-connection)")
        );
    }
}
