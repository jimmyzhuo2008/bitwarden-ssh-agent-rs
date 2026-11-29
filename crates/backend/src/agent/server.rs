use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use bw_ssh_agent_shared::routing::PeerTargetContext;
use bw_ssh_agent_shared::transport::{sanitize_display_text, serve_local_endpoint, wake_local_endpoint};

use crate::agent::peer_context::detect_peer_target;
use crate::agent::protocol::{
    SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, decode_sign_request, encode_identities_answer, encode_sign_response,
    extract_userauth_target, extract_userauth_user, read_packet, write_failure, write_packet,
};
use crate::agent::{AgentServerStatus, format_agent_endpoint};
use crate::daemon::DaemonCore;

const MAX_AGENT_CONNECTIONS: usize = 64;

pub struct AgentServerHandle {
    stop_flag: Arc<AtomicBool>,
    endpoint: String,
}

impl AgentServerHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        wake_local_endpoint(&self.endpoint);
    }
}

pub fn start_agent_server(
    core: Arc<DaemonCore>,
    configured_endpoint: &str,
    status_slot: Arc<Mutex<AgentServerStatus>>,
) -> AgentServerHandle {
    let endpoint = format_agent_endpoint(configured_endpoint);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let thread_stop = Arc::clone(&stop_flag);
    let thread_ep = endpoint.clone();

    let _ = thread::Builder::new()
        .name("bw-ssh-agent-server".to_string())
        .spawn(move || {
            let status_listen = Arc::clone(&status_slot);
            let ep_listen = thread_ep.clone();
            let status_err = Arc::clone(&status_slot);
            let ep_err = thread_ep.clone();

            serve_local_endpoint(
                &thread_ep,
                thread_stop,
                MAX_AGENT_CONNECTIONS,
                move || {
                    if let Ok(mut s) = status_listen.lock() {
                        *s = AgentServerStatus::Listening {
                            endpoint: ep_listen,
                        };
                    }
                },
                move |message| {
                    if let Ok(mut s) = status_err.lock() {
                        *s = AgentServerStatus::Error {
                            endpoint: ep_err.clone(),
                            message,
                        };
                    }
                },
                Arc::new(move |stream, peer: bw_ssh_agent_shared::transport::PeerInfo| {
                    let process_name = sanitize_display_text(&peer.process_name, 128);
                    let process_name = if process_name.is_empty() {
                        "ssh-client".to_string()
                    } else {
                        process_name
                    };
                    handle_agent_connection(stream, &core, process_name, peer.pid);
                }),
            );
        });

    AgentServerHandle {
        stop_flag,
        endpoint,
    }
}

fn handle_agent_connection<S: Read + Write>(
    mut stream: S,
    core: &Arc<DaemonCore>,
    client_process: String,
    client_pid: u32,
) {
    let mut last_peer_target: Option<PeerTargetContext> = None;

    while let Ok(Some((msg_type, payload))) = read_packet(&mut stream) {
        let write_res = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let target = detect_peer_target(client_pid, &client_process);
                let ids = core.agent_identities_for_target(&target);
                last_peer_target = Some(target);
                let body = encode_identities_answer(&ids);
                write_packet(&mut stream, SSH_AGENT_IDENTITIES_ANSWER, &body)
            }
            SSH_AGENTC_SIGN_REQUEST => match decode_sign_request(&payload) {
                Ok(sign_req) => {
                    let live_target = detect_peer_target(client_pid, &client_process);
                    let effective_target = if live_target.has_usable_target() {
                        last_peer_target = Some(live_target.clone());
                        live_target
                    } else {
                        last_peer_target.clone().unwrap_or(live_target)
                    };
                    let user = extract_userauth_user(&sign_req.data);
                    let raw_target = effective_target
                        .format_target_display(user.as_deref())
                        .or_else(|| extract_userauth_target(&sign_req.data))
                        .unwrap_or_else(|| "SSH Session".to_string());
                    let target_host = sanitize_display_text(&raw_target, 256);
                    let target_host = if target_host.is_empty() {
                        "SSH Session".to_string()
                    } else {
                        target_host
                    };
                    match core.agent_sign_request(
                        &sign_req.key_blob,
                        &sign_req.data,
                        sign_req.flags,
                        client_process.clone(),
                        client_pid,
                        target_host,
                    ) {
                        Ok(sig_blob) => {
                            let body = encode_sign_response(&sig_blob);
                            write_packet(&mut stream, SSH_AGENT_SIGN_RESPONSE, &body)
                        }
                        Err(_) => write_failure(&mut stream),
                    }
                }
                Err(_) => write_failure(&mut stream),
            },
            _ => write_failure(&mut stream),
        };

        if write_res.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, Cursor};

    use chrono::Utc;
    use signature::Verifier;
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    use ssh_key::{HashAlg, PrivateKey};

    use bw_ssh_agent_shared::config::AppConfig;
    use bw_ssh_agent_shared::models::{ApprovalMode, SshKeyInfo};

    use crate::agent::protocol::{
        SSH_AGENT_FAILURE, write_ssh_string,
    };
    use crate::bitwarden::DecryptedSshKey;

    use super::*;

    struct MemoryChannel {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for MemoryChannel {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for MemoryChannel {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.output.flush()
        }
    }

    fn read_all_packets(bytes: &[u8]) -> VecDeque<(u8, Vec<u8>)> {
        let mut cur = bytes;
        let mut out = VecDeque::new();
        while let Some(pkt) = read_packet(&mut cur).unwrap() {
            out.push_back(pkt);
        }
        out
    }

    #[test]
    fn agent_connection_lists_identities_signs_and_rejects_mutations() {
        let kp = Ed25519Keypair::from_seed(&[21u8; 32]);
        let pk = PrivateKey::new(KeypairData::Ed25519(kp), "agent-srv-key").unwrap();
        let pub_key = pk.public_key().clone();
        let pub_blob = pub_key.to_bytes().unwrap();

        let cfg = AppConfig {
            approval_mode: ApprovalMode::AutoApprove,
            host_routing_enabled: false,
            ..Default::default()
        };
        let core = DaemonCore::new_for_test(cfg);

        let mut req_bytes = Vec::new();
        write_packet(&mut req_bytes, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();

        let mut ch_locked = MemoryChannel {
            input: Cursor::new(req_bytes.clone()),
            output: Vec::new(),
        };
        handle_agent_connection(&mut ch_locked, &core, "ssh.exe".to_string(), 0);
        let mut pkts_locked = read_all_packets(&ch_locked.output);
        let (t, p) = pkts_locked.pop_front().unwrap();
        assert_eq!(t, SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(u32::from_be_bytes([p[0], p[1], p[2], p[3]]), 0);

        core.seed_unlocked_keys_for_test(vec![DecryptedSshKey {
            info: SshKeyInfo {
                id: "id-1".to_string(),
                name: "agent-srv-key".to_string(),
                key_type: pub_key.algorithm().as_str().to_string(),
                fingerprint: pub_key.fingerprint(HashAlg::Sha256).to_string(),
                public_key: pub_key.to_openssh().unwrap(),
                updated_at: Utc::now(),
            },
            public_key_blob: pub_blob.clone(),
            private_key_openssh: pk.to_openssh(ssh_key::LineEnding::LF).unwrap(),
        }]);

        let mut wire_in = Vec::new();
        write_packet(&mut wire_in, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();

        let msg = b"wire-sign-payload";
        let mut sign_payload = Vec::new();
        write_ssh_string(&mut sign_payload, &pub_blob);
        write_ssh_string(&mut sign_payload, msg);
        sign_payload.extend_from_slice(&0u32.to_be_bytes());
        write_packet(&mut wire_in, SSH_AGENTC_SIGN_REQUEST, &sign_payload).unwrap();

        let mut unknown_sign = Vec::new();
        write_ssh_string(&mut unknown_sign, b"non-existent-blob");
        write_ssh_string(&mut unknown_sign, msg);
        unknown_sign.extend_from_slice(&0u32.to_be_bytes());
        write_packet(&mut wire_in, SSH_AGENTC_SIGN_REQUEST, &unknown_sign).unwrap();

        write_packet(&mut wire_in, SSH_AGENTC_SIGN_REQUEST, &[0, 0, 0, 5]).unwrap();
        write_packet(&mut wire_in, 17, &[]).unwrap();
        write_packet(&mut wire_in, 19, &[]).unwrap();
        write_packet(&mut wire_in, 22, &[]).unwrap();

        let mut ch = MemoryChannel {
            input: Cursor::new(wire_in),
            output: Vec::new(),
        };
        handle_agent_connection(&mut ch, &core, "ssh.exe".to_string(), 0);
        let mut pkts = read_all_packets(&ch.output);

        let (t_ids, p_ids) = pkts.pop_front().unwrap();
        assert_eq!(t_ids, SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(u32::from_be_bytes([p_ids[0], p_ids[1], p_ids[2], p_ids[3]]), 1);

        let (t_sig, p_sig) = pkts.pop_front().unwrap();
        assert_eq!(t_sig, SSH_AGENT_SIGN_RESPONSE);
        let sig_len = u32::from_be_bytes([p_sig[0], p_sig[1], p_sig[2], p_sig[3]]) as usize;
        let parsed_sig = ssh_key::Signature::try_from(&p_sig[4..4 + sig_len]).unwrap();
        Verifier::verify(&pub_key, msg, &parsed_sig).unwrap();

        for _ in 0..5 {
            let (t_fail, _) = pkts.pop_front().unwrap();
            assert_eq!(t_fail, SSH_AGENT_FAILURE);
        }
        assert!(pkts.is_empty());
    }
}
