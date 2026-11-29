use bw_ssh_agent_shared::models::{
    ApprovalMode, DecisionOutcome, LanguagePreference, RuleTarget, ThemePreference,
    TwoFactorProvider,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

pub fn resolve_lang(pref: LanguagePreference) -> Lang {
    match pref {
        LanguagePreference::ZhCn => Lang::Zh,
        LanguagePreference::EnUs => Lang::En,
        LanguagePreference::System => detect_system_lang(),
    }
}

pub fn detect_system_lang() -> Lang {
    let locale = sys_locale::get_locale().unwrap_or_else(|| "en-US".to_string());
    if locale.to_ascii_lowercase().starts_with("zh") {
        Lang::Zh
    } else {
        Lang::En
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Text {
    pub lang: Lang,
}

impl Text {
    pub fn new(pref: LanguagePreference) -> Self {
        Self {
            lang: resolve_lang(pref),
        }
    }

    pub fn t<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        match self.lang {
            Lang::Zh => zh,
            Lang::En => en,
        }
    }

    pub fn app_title(&self) -> &'static str {
        "Bitwarden SSH Agent"
    }

    pub fn approval_mode_label(&self, mode: ApprovalMode) -> &'static str {
        match (self.lang, mode) {
            (Lang::Zh, ApprovalMode::AlwaysAsk) => "每次询问",
            (Lang::En, ApprovalMode::AlwaysAsk) => "Always Ask",
            (Lang::Zh, ApprovalMode::AskOncePerSession) => "本次会话记住",
            (Lang::En, ApprovalMode::AskOncePerSession) => "Remember for Session",
            (Lang::Zh, ApprovalMode::AutoApprove) => "自动批准（黑名单除外）",
            (Lang::En, ApprovalMode::AutoApprove) => "Auto Approve (Except Blacklist)",
            (Lang::Zh, ApprovalMode::DenyAll) => "默认拒绝（仅放行白名单）",
            (Lang::En, ApprovalMode::DenyAll) => "Deny by Default (Whitelist Only)",
        }
    }

    pub fn approval_mode_desc(&self, mode: ApprovalMode) -> &'static str {
        match (self.lang, mode) {
            (Lang::Zh, ApprovalMode::AlwaysAsk) => "每次 SSH 签名请求都弹出右下角确认卡片（白名单除外）",
            (Lang::En, ApprovalMode::AlwaysAsk) => "Prompt at bottom-right for every SSH signing request (except whitelist)",
            (Lang::Zh, ApprovalMode::AskOncePerSession) => "批准一次后在设定时长内自动放行同一密钥与进程",
            (Lang::En, ApprovalMode::AskOncePerSession) => "Cache approval per key & process for the configured TTL",
            (Lang::Zh, ApprovalMode::AutoApprove) => "除命中黑名单外自动批准所有请求，适合可信开发环境",
            (Lang::En, ApprovalMode::AutoApprove) => "Approve all requests unless matched by blacklist",
            (Lang::Zh, ApprovalMode::DenyAll) => "最高安全级别：仅允许白名单内的密钥/进程/主机签名",
            (Lang::En, ApprovalMode::DenyAll) => "Strictest mode: only allow requests matched by whitelist",
        }
    }

    pub fn rule_target_label(&self, target: RuleTarget) -> &'static str {
        match (self.lang, target) {
            (Lang::Zh, RuleTarget::KeyFingerprint) => "密钥指纹/名称",
            (Lang::En, RuleTarget::KeyFingerprint) => "Key Fingerprint / Name",
            (Lang::Zh, RuleTarget::ProcessName) => "客户端进程",
            (Lang::En, RuleTarget::ProcessName) => "Client Process",
            (Lang::Zh, RuleTarget::HostPattern) => "目标主机",
            (Lang::En, RuleTarget::HostPattern) => "Target Host",
        }
    }

    pub fn outcome_label(&self, outcome: DecisionOutcome) -> &'static str {
        match (self.lang, outcome) {
            (Lang::Zh, DecisionOutcome::ApprovedOnce) => "已批准",
            (Lang::En, DecisionOutcome::ApprovedOnce) => "Approved",
            (Lang::Zh, DecisionOutcome::ApprovedSession) => "已批准(会话)",
            (Lang::En, DecisionOutcome::ApprovedSession) => "Approved (Session)",
            (Lang::Zh, DecisionOutcome::ApprovedSessionCache) => "会话缓存放行",
            (Lang::En, DecisionOutcome::ApprovedSessionCache) => "Session Cached",
            (Lang::Zh, DecisionOutcome::ApprovedWhitelist) => "白名单放行",
            (Lang::En, DecisionOutcome::ApprovedWhitelist) => "Whitelisted",
            (Lang::Zh, DecisionOutcome::ApprovedAuto) => "自动放行",
            (Lang::En, DecisionOutcome::ApprovedAuto) => "Auto-Approved",
            (Lang::Zh, DecisionOutcome::DeniedUser) => "已拒绝",
            (Lang::En, DecisionOutcome::DeniedUser) => "Denied",
            (Lang::Zh, DecisionOutcome::DeniedBlacklist) => "黑名单拦截",
            (Lang::En, DecisionOutcome::DeniedBlacklist) => "Blacklisted",
            (Lang::Zh, DecisionOutcome::DeniedPolicy) => "策略拒绝",
            (Lang::En, DecisionOutcome::DeniedPolicy) => "Policy Denied",
            (Lang::Zh, DecisionOutcome::DeniedLockedOrPaused) => "已锁定/暂停",
            (Lang::En, DecisionOutcome::DeniedLockedOrPaused) => "Locked / Paused",
            (Lang::Zh, DecisionOutcome::TimedOut) => "确认超时",
            (Lang::En, DecisionOutcome::TimedOut) => "Timed Out",
        }
    }

    pub fn language_pref_label(&self, pref: LanguagePreference) -> &'static str {
        match (self.lang, pref) {
            (Lang::Zh, LanguagePreference::System) => "跟随系统",
            (Lang::En, LanguagePreference::System) => "Follow System",
            (_, LanguagePreference::ZhCn) => "简体中文",
            (_, LanguagePreference::EnUs) => "English",
        }
    }

    pub fn theme_pref_label(&self, pref: ThemePreference) -> &'static str {
        match (self.lang, pref) {
            (Lang::Zh, ThemePreference::System) => "跟随系统",
            (Lang::En, ThemePreference::System) => "System",
            (Lang::Zh, ThemePreference::Light) => "浅色",
            (Lang::En, ThemePreference::Light) => "Light",
            (Lang::Zh, ThemePreference::Dark) => "深色",
            (Lang::En, ThemePreference::Dark) => "Dark",
        }
    }

    pub fn two_factor_provider_label(&self, p: TwoFactorProvider) -> String {
        match (self.lang, p) {
            (Lang::Zh, TwoFactorProvider::Authenticator) => "身份验证器 App (TOTP)".to_string(),
            (Lang::En, TwoFactorProvider::Authenticator) => "Authenticator App (TOTP)".to_string(),
            (Lang::Zh, TwoFactorProvider::Email) => "邮箱验证码".to_string(),
            (Lang::En, TwoFactorProvider::Email) => "Email Verification".to_string(),
            (Lang::Zh, TwoFactorProvider::Duo) => "Duo".to_string(),
            (Lang::En, TwoFactorProvider::Duo) => "Duo".to_string(),
            (Lang::Zh, TwoFactorProvider::YubiKey) => "YubiKey OTP".to_string(),
            (Lang::En, TwoFactorProvider::YubiKey) => "YubiKey OTP".to_string(),
            (Lang::Zh, TwoFactorProvider::Other(c)) => format!("两步验证方式 #{c}"),
            (Lang::En, TwoFactorProvider::Other(c)) => format!("2FA Provider #{c}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_language_preferences_override_system() {
        assert_eq!(resolve_lang(LanguagePreference::ZhCn), Lang::Zh);
        assert_eq!(resolve_lang(LanguagePreference::EnUs), Lang::En);
        assert_eq!(Text::new(LanguagePreference::ZhCn).t("中文", "English"), "中文");
        assert_eq!(Text::new(LanguagePreference::EnUs).t("中文", "English"), "English");
    }

    #[test]
    fn all_label_mappings_return_non_empty_strings_for_zh_and_en() {
        for pref in [LanguagePreference::ZhCn, LanguagePreference::EnUs] {
            let t = Text::new(pref);
            assert!(!t.app_title().is_empty());
            for mode in [
                ApprovalMode::AlwaysAsk,
                ApprovalMode::AskOncePerSession,
                ApprovalMode::AutoApprove,
                ApprovalMode::DenyAll,
            ] {
                assert!(!t.approval_mode_label(mode).is_empty());
                assert!(!t.approval_mode_desc(mode).is_empty());
            }
            for target in [
                RuleTarget::KeyFingerprint,
                RuleTarget::ProcessName,
                RuleTarget::HostPattern,
            ] {
                assert!(!t.rule_target_label(target).is_empty());
            }
            for outcome in [
                DecisionOutcome::ApprovedOnce,
                DecisionOutcome::ApprovedSession,
                DecisionOutcome::ApprovedSessionCache,
                DecisionOutcome::ApprovedWhitelist,
                DecisionOutcome::ApprovedAuto,
                DecisionOutcome::DeniedUser,
                DecisionOutcome::DeniedBlacklist,
                DecisionOutcome::DeniedPolicy,
                DecisionOutcome::DeniedLockedOrPaused,
                DecisionOutcome::TimedOut,
            ] {
                assert!(!t.outcome_label(outcome).is_empty());
            }
            for lp in [
                LanguagePreference::System,
                LanguagePreference::ZhCn,
                LanguagePreference::EnUs,
            ] {
                assert!(!t.language_pref_label(lp).is_empty());
            }
            for tp in [
                ThemePreference::System,
                ThemePreference::Light,
                ThemePreference::Dark,
            ] {
                assert!(!t.theme_pref_label(tp).is_empty());
            }
            for p in [
                TwoFactorProvider::Authenticator,
                TwoFactorProvider::Email,
                TwoFactorProvider::Duo,
                TwoFactorProvider::YubiKey,
                TwoFactorProvider::Other(7),
            ] {
                assert!(!t.two_factor_provider_label(p).is_empty());
            }
        }
    }
}
