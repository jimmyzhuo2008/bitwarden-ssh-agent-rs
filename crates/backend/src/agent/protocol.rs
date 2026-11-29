use std::io::{self, Read, Write};

use bw_ssh_agent_shared::transport::sanitize_display_text;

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
    let total_len = u32::try_from(1usize.saturating_add(payload.len())).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH agent packet payload too large",
        )
    })?;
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

fn parse_userauth_request(mut data: &[u8]) -> Option<(String, String)> {
    let _session_id = read_ssh_string(&mut data).ok()?;
    let msg_type = *data.first()?;
    data = &data[1..];
    if msg_type != 50 {
        return None;
    }
    let user_bytes = read_ssh_string(&mut data).ok()?;
    let service_bytes = read_ssh_string(&mut data).ok()?;
    let method_bytes = read_ssh_string(&mut data).ok()?;

    let user = sanitize_display_text(std::str::from_utf8(user_bytes).ok()?, 64);
    let service = sanitize_display_text(std::str::from_utf8(service_bytes).ok()?, 64);
    let method = std::str::from_utf8(method_bytes).ok()?;

    if method == "publickey" && !user.is_empty() {
        Some((user, service))
    } else {
        None
    }
}

pub fn extract_userauth_target(data: &[u8]) -> Option<String> {
    let (user, service) = parse_userauth_request(data)?;
    Some(format!("{user} ({service})"))
}

pub fn extract_userauth_user(data: &[u8]) -> Option<String> {
    let (user, _) = parse_userauth_request(data)?;
    Some(user)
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
        data.push(50);
        write_ssh_string(&mut data, b"git");
        write_ssh_string(&mut data, b"ssh-connection");
        write_ssh_string(&mut data, b"publickey");
        assert_eq!(
            extract_userauth_target(&data).as_deref(),
            Some("git (ssh-connection)")
        );
        assert_eq!(extract_userauth_user(&data).as_deref(), Some("git"));
    }

    #[test]
    fn read_packet_handles_eof_and_rejects_invalid_lengths() {
        assert!(read_packet(&mut [].as_slice()).unwrap().is_none());

        let zero_len = 0u32.to_be_bytes();
        let err_zero = read_packet(&mut zero_len.as_slice()).unwrap_err();
        assert_eq!(err_zero.kind(), io::ErrorKind::InvalidData);

        let too_big = ((MAX_AGENT_PACKET_LEN + 1) as u32).to_be_bytes();
        let err_big = read_packet(&mut too_big.as_slice()).unwrap_err();
        assert_eq!(err_big.kind(), io::ErrorKind::InvalidData);

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&10u32.to_be_bytes());
        truncated.extend_from_slice(&[11, 1, 2]);
        assert!(read_packet(&mut truncated.as_slice()).is_err());
    }

    #[test]
    fn encode_identities_and_sign_response_and_failure_packets() {
        let mut out = Vec::new();
        write_failure(&mut out).unwrap();
        let (msg_type, payload) = read_packet(&mut out.as_slice()).unwrap().unwrap();
        assert_eq!(msg_type, SSH_AGENT_FAILURE);
        assert!(payload.is_empty());

        let ids = vec![
            (b"blob1".to_vec(), "key-one".to_string()),
            (b"blob2".to_vec(), "key-two".to_string()),
        ];
        let encoded_ids = encode_identities_answer(&ids);
        let mut cur = encoded_ids.as_slice();
        assert_eq!(read_u32(&mut cur).unwrap(), 2);
        assert_eq!(read_ssh_string(&mut cur).unwrap(), b"blob1");
        assert_eq!(read_ssh_string(&mut cur).unwrap(), b"key-one");
        assert_eq!(read_ssh_string(&mut cur).unwrap(), b"blob2");
        assert_eq!(read_ssh_string(&mut cur).unwrap(), b"key-two");
        assert!(cur.is_empty());

        let sig_blob = encode_ssh_signature_blob("ssh-ed25519", b"rawsig");
        let resp = encode_sign_response(&sig_blob);
        let mut resp_cur = resp.as_slice();
        let inner = read_ssh_string(&mut resp_cur).unwrap();
        assert_eq!(inner, sig_blob.as_slice());
        assert!(resp_cur.is_empty());
    }

    #[test]
    fn decode_sign_request_rejects_truncated_payloads() {
        assert!(decode_sign_request(&[]).is_err());
        let mut partial = Vec::new();
        write_ssh_string(&mut partial, b"pub-blob");
        write_ssh_string(&mut partial, b"data");
        assert!(decode_sign_request(&partial).is_err());
    }

    #[test]
    fn userauth_extraction_sanitizes_and_rejects_non_publickey() {
        let mut non_50 = Vec::new();
        write_ssh_string(&mut non_50, b"sid");
        non_50.push(51);
        write_ssh_string(&mut non_50, b"git");
        write_ssh_string(&mut non_50, b"ssh-connection");
        write_ssh_string(&mut non_50, b"publickey");
        assert!(extract_userauth_target(&non_50).is_none());

        let mut password_method = Vec::new();
        write_ssh_string(&mut password_method, b"sid");
        password_method.push(50);
        write_ssh_string(&mut password_method, b"git");
        write_ssh_string(&mut password_method, b"ssh-connection");
        write_ssh_string(&mut password_method, b"password");
        assert!(extract_userauth_user(&password_method).is_none());

        let mut dirty = Vec::new();
        write_ssh_string(&mut dirty, b"sid");
        dirty.push(50);
        write_ssh_string(&mut dirty, "git\u{202E}\x07".as_bytes());
        write_ssh_string(&mut dirty, "ssh-\nconn".as_bytes());
        write_ssh_string(&mut dirty, b"publickey");
        assert_eq!(
            extract_userauth_target(&dirty).as_deref(),
            Some("git (ssh-conn)")
        );
    }
}
