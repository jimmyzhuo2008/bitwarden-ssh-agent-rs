use chrono::{DateTime, Utc};

use crate::config::AppConfig;
use crate::core::models::{
    AccessRule, ApprovalMode, AuthStatus, DecisionOutcome, RuleTarget, SessionApprovalInfo,
    SignRequest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOutcome {
    Allow {
        outcome: DecisionOutcome,
        reason: String,
    },
    Deny {
        outcome: DecisionOutcome,
        reason: String,
    },
    PromptUser,
}

pub fn evaluate_request(
    auth_status: &AuthStatus,
    agent_paused: bool,
    config: &AppConfig,
    session_cache: &[SessionApprovalInfo],
    request: &SignRequest,
    now: DateTime<Utc>,
) -> PolicyOutcome {
    if !auth_status.is_unlocked() {
        return PolicyOutcome::Deny {
            outcome: DecisionOutcome::DeniedLockedOrPaused,
            reason: "Vault is locked or logged out".to_string(),
        };
    }

    if agent_paused {
        return PolicyOutcome::Deny {
            outcome: DecisionOutcome::DeniedLockedOrPaused,
            reason: "SSH Agent is paused".to_string(),
        };
    }

    if let Some(rule) = find_matching_rule(&config.blacklist, request) {
        return PolicyOutcome::Deny {
            outcome: DecisionOutcome::DeniedBlacklist,
            reason: format!("Matched blacklist rule: {}", rule.pattern),
        };
    }

    if let Some(rule) = find_matching_rule(&config.whitelist, request) {
        return PolicyOutcome::Allow {
            outcome: DecisionOutcome::ApprovedWhitelist,
            reason: format!("Matched whitelist rule: {}", rule.pattern),
        };
    }

    match config.approval_mode {
        ApprovalMode::AutoApprove => PolicyOutcome::Allow {
            outcome: DecisionOutcome::ApprovedAuto,
            reason: "Auto-approve policy".to_string(),
        },
        ApprovalMode::DenyAll => PolicyOutcome::Deny {
            outcome: DecisionOutcome::DeniedPolicy,
            reason: "Deny-all policy (not in whitelist)".to_string(),
        },
        ApprovalMode::AskOncePerSession => {
            let cached = session_cache.iter().any(|entry| {
                entry.expires_at > now
                    && entry.key_fingerprint == request.key_fingerprint
                    && entry
                        .client_process
                        .eq_ignore_ascii_case(&request.client_process)
            });
            if cached {
                PolicyOutcome::Allow {
                    outcome: DecisionOutcome::ApprovedSessionCache,
                    reason: "Active session approval".to_string(),
                }
            } else {
                PolicyOutcome::PromptUser
            }
        }
        ApprovalMode::AlwaysAsk => PolicyOutcome::PromptUser,
    }
}

pub fn find_matching_rule<'a>(
    rules: &'a [AccessRule],
    request: &SignRequest,
) -> Option<&'a AccessRule> {
    rules
        .iter()
        .find(|rule| rule.enabled && rule_matches(rule, request))
}

pub fn rule_matches(rule: &AccessRule, request: &SignRequest) -> bool {
    let pat = rule.pattern.trim();
    if pat.is_empty() {
        return false;
    }
    match rule.target {
        RuleTarget::KeyFingerprint => {
            wildcard_match(pat, &request.key_fingerprint) || wildcard_match(pat, &request.key_name)
        }
        RuleTarget::ProcessName => wildcard_match(pat, &request.client_process),
        RuleTarget::HostPattern => wildcard_match(pat, &request.target_host),
    }
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

pub fn key_rule_status(
    config: &AppConfig,
    fingerprint: &str,
    name: &str,
) -> (bool, bool) {
    let dummy = SignRequest {
        request_id: String::new(),
        key_id: String::new(),
        key_name: name.to_string(),
        key_type: String::new(),
        key_fingerprint: fingerprint.to_string(),
        client_process: String::new(),
        client_pid: 0,
        target_host: String::new(),
        created_at: Utc::now(),
        timeout_secs: 30,
    };
    let in_white = config
        .whitelist
        .iter()
        .any(|r| r.enabled && r.target == RuleTarget::KeyFingerprint && rule_matches(r, &dummy));
    let in_black = config
        .blacklist
        .iter()
        .any(|r| r.enabled && r.target == RuleTarget::KeyFingerprint && rule_matches(r, &dummy));
    (in_white, in_black)
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn sample_req() -> SignRequest {
        SignRequest {
            request_id: "req-1".to_string(),
            key_id: "key-1".to_string(),
            key_name: "Work GitHub".to_string(),
            key_type: "ssh-ed25519".to_string(),
            key_fingerprint: "SHA256:AbCdEf123456".to_string(),
            client_process: "git.exe".to_string(),
            client_pid: 1234,
            target_host: "git@github.com".to_string(),
            created_at: Utc::now(),
            timeout_secs: 30,
        }
    }

    fn unlocked() -> AuthStatus {
        AuthStatus::Unlocked {
            email: "alice@example.com".to_string(),
            server_url: "https://vault.bitwarden.com".to_string(),
        }
    }

    fn rule(target: RuleTarget, pattern: &str) -> AccessRule {
        AccessRule {
            id: "r1".to_string(),
            target,
            pattern: pattern.to_string(),
            note: String::new(),
            enabled: true,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn locked_or_paused_always_denies() {
        let req = sample_req();
        let cfg = AppConfig {
            approval_mode: ApprovalMode::AutoApprove,
            ..Default::default()
        };
        let res = evaluate_request(&AuthStatus::LoggedOut, false, &cfg, &[], &req, Utc::now());
        assert!(matches!(
            res,
            PolicyOutcome::Deny {
                outcome: DecisionOutcome::DeniedLockedOrPaused,
                ..
            }
        ));

        let res_paused = evaluate_request(&unlocked(), true, &cfg, &[], &req, Utc::now());
        assert!(matches!(
            res_paused,
            PolicyOutcome::Deny {
                outcome: DecisionOutcome::DeniedLockedOrPaused,
                ..
            }
        ));
    }

    #[test]
    fn blacklist_takes_priority_over_whitelist() {
        let req = sample_req();
        let cfg = AppConfig {
            whitelist: vec![rule(RuleTarget::ProcessName, "git.exe")],
            blacklist: vec![rule(RuleTarget::HostPattern, "*github.com")],
            ..Default::default()
        };
        let res = evaluate_request(&unlocked(), false, &cfg, &[], &req, Utc::now());
        assert!(matches!(
            res,
            PolicyOutcome::Deny {
                outcome: DecisionOutcome::DeniedBlacklist,
                ..
            }
        ));
    }

    #[test]
    fn whitelist_overrides_deny_all_and_always_ask() {
        let req = sample_req();
        let cfg = AppConfig {
            approval_mode: ApprovalMode::DenyAll,
            whitelist: vec![rule(RuleTarget::HostPattern, "*github*")],
            ..Default::default()
        };
        let res = evaluate_request(&unlocked(), false, &cfg, &[], &req, Utc::now());
        assert!(matches!(
            res,
            PolicyOutcome::Allow {
                outcome: DecisionOutcome::ApprovedWhitelist,
                ..
            }
        ));
    }

    #[test]
    fn session_cache_respects_ttl() {
        let req = sample_req();
        let now = Utc::now();
        let cfg = AppConfig {
            approval_mode: ApprovalMode::AskOncePerSession,
            ..Default::default()
        };
        let valid_cache = vec![SessionApprovalInfo {
            key_fingerprint: req.key_fingerprint.clone(),
            key_name: req.key_name.clone(),
            client_process: "GIT.EXE".to_string(),
            expires_at: now + Duration::minutes(5),
        }];
        let res = evaluate_request(&unlocked(), false, &cfg, &valid_cache, &req, now);
        assert!(matches!(
            res,
            PolicyOutcome::Allow {
                outcome: DecisionOutcome::ApprovedSessionCache,
                ..
            }
        ));

        let expired_cache = vec![SessionApprovalInfo {
            key_fingerprint: req.key_fingerprint.clone(),
            key_name: req.key_name.clone(),
            client_process: "git.exe".to_string(),
            expires_at: now - Duration::seconds(1),
        }];
        let res_expired = evaluate_request(&unlocked(), false, &cfg, &expired_cache, &req, now);
        assert_eq!(res_expired, PolicyOutcome::PromptUser);
    }

    #[test]
    fn wildcard_matching_works() {
        assert!(wildcard_match("*github.com", "git@github.com"));
        assert!(wildcard_match("SHA256:abcdef*", "SHA256:AbCdEf123456"));
        assert!(!wildcard_match("gitlab*", "git@github.com"));
    }

    #[test]
    fn approval_modes_always_ask_auto_approve_and_deny_all() {
        let req = sample_req();
        let now = Utc::now();
        let cache = vec![SessionApprovalInfo {
            key_fingerprint: req.key_fingerprint.clone(),
            key_name: req.key_name.clone(),
            client_process: req.client_process.clone(),
            expires_at: now + Duration::minutes(5),
        }];

        let always_ask = AppConfig {
            approval_mode: ApprovalMode::AlwaysAsk,
            ..Default::default()
        };
        assert_eq!(
            evaluate_request(&unlocked(), false, &always_ask, &cache, &req, now),
            PolicyOutcome::PromptUser
        );

        let auto_approve = AppConfig {
            approval_mode: ApprovalMode::AutoApprove,
            ..Default::default()
        };
        assert!(matches!(
            evaluate_request(&unlocked(), false, &auto_approve, &[], &req, now),
            PolicyOutcome::Allow {
                outcome: DecisionOutcome::ApprovedAuto,
                ..
            }
        ));

        let deny_all = AppConfig {
            approval_mode: ApprovalMode::DenyAll,
            ..Default::default()
        };
        assert!(matches!(
            evaluate_request(&unlocked(), false, &deny_all, &[], &req, now),
            PolicyOutcome::Deny {
                outcome: DecisionOutcome::DeniedPolicy,
                ..
            }
        ));
    }

    #[test]
    fn disabled_and_empty_rules_are_ignored_and_key_rule_status_works() {
        let mut disabled_rule = rule(RuleTarget::KeyFingerprint, "Work GitHub");
        disabled_rule.enabled = false;
        let empty_rule = rule(RuleTarget::KeyFingerprint, "   ");

        let cfg = AppConfig {
            whitelist: vec![disabled_rule, empty_rule, rule(RuleTarget::KeyFingerprint, "*GitHub")],
            blacklist: vec![rule(RuleTarget::KeyFingerprint, "SHA256:Blocked*")],
            ..Default::default()
        };

        assert_eq!(
            key_rule_status(&cfg, "SHA256:AbCdEf123456", "Work GitHub"),
            (true, false)
        );
        assert_eq!(
            key_rule_status(&cfg, "SHA256:Blocked123", "Personal"),
            (false, true)
        );
        assert_eq!(
            key_rule_status(&cfg, "SHA256:Other", "Other"),
            (false, false)
        );
    }

    #[test]
    fn wildcard_match_edge_cases() {
        assert!(wildcard_match("", ""));
        assert!(!wildcard_match("", "abc"));
        assert!(wildcard_match("***", "anything"));
        assert!(wildcard_match("a***b*c", "axxxbyyyc"));
        assert!(!wildcard_match("a***b*c", "axxxbyyy"));
        assert!(wildcard_match("*ÜBER*", "my-über-host"));
    }
}
