package com.centralauth.monitoring;

import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Every security event in one place: it is COUNTED (metrics at /actuator/prometheus)
 * and written to the AUDIT log (who did what, from where).
 *
 * Metrics (Prometheus names):
 *   auth_login_total{method, result, reason}       sign-ins: local / google, success / failure
 *   auth_signup_total{method, result}              new accounts: created / refused
 *   auth_tokens_issued_total{client}               access tokens per app (account-portal, postman, …)
 *   auth_admin_actions_total{action}               role_change, invite, remove_user
 *   auth_password_changes_total{type, result}      set / change, success / failure
 *
 * Never pass passwords, tokens, codes or secrets here. Every audit line also carries the request's traceId.
 */
@Component
public class AuthEvents {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");

    private final MeterRegistry meters;

    public AuthEvents(MeterRegistry meters) {
        this.meters = meters;
    }

    public void loginSucceeded(String method, String userId, String ip) {
        meters.counter("auth.login", "method", method, "result", "success", "reason", "none").increment();
        audit.info("login.success method={} user={} ip={}", method, userId, ip);
    }

    /** reason: a short code such as bad_credentials, signup_not_allowed, account_link_refused. */
    public void loginFailed(String method, String reason, String email, String ip) {
        meters.counter("auth.login", "method", method, "result", "failure", "reason", reason).increment();
        audit.warn("login.failure method={} reason={} email={} ip={}", method, reason, email, ip);
    }

    /** result: created or refused. */
    public void signUp(String method, String result, String email) {
        meters.counter("auth.signup", "method", method, "result", result).increment();
        audit.info("signup.{} method={} email={}", result, method, email);
    }

    /** Counted only: tokens are issued often, so they are not audited one by one. */
    public void tokenIssued(String clientId) {
        meters.counter("auth.tokens.issued", "client", clientId).increment();
    }

    /** action: role_change, invite or remove_user. */
    public void adminAction(String action, String adminId, String target, String details) {
        meters.counter("auth.admin.actions", "action", action).increment();
        audit.info("admin.{} by={} target={} {}", action, adminId, target, details);
    }

    /** type: set (first password) or change. */
    public void passwordChanged(String userId, String type, boolean success) {
        meters.counter("auth.password.changes", "type", type, "result", success ? "success" : "failure").increment();
        if (success) audit.info("password.{} user={}", type, userId);
        else audit.warn("password.{}.failure user={} reason=wrong_current_password", type, userId);
    }
}
