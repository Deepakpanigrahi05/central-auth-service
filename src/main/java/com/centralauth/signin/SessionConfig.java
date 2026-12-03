package com.centralauth.signin;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.data.mongo.MongoIndexedSessionRepository;
import org.springframework.session.data.mongo.config.annotation.web.http.EnableMongoHttpSession;

import java.time.Duration;

/**
 * The central login's session (the "you are signed in" cookie, plus the login form's CSRF token and the
 * page to return to) lives in MongoDB (collection http_sessions), not in one server's memory.
 * On Vercel the login page may come from one server and the form post reach another: with memory sessions
 * that gave 403 (CSRF token unknown) or a lost sign-in. The cookie is now called SESSION.
 *
 * app.sessions.store=memory switches this off (tests without MongoDB).
 */
@Configuration
@ConditionalOnProperty(name = "app.sessions.store", havingValue = "mongodb", matchIfMissing = true)
@EnableMongoHttpSession(collectionName = "http_sessions")
public class SessionConfig {

    /** How long the central login remembers you without activity (SSO_SESSION_TIMEOUT, default 8h). */
    @Bean
    public SessionRepositoryCustomizer<MongoIndexedSessionRepository> sessionTimeout(
            @Value("${server.servlet.session.timeout:8h}") Duration timeout) {
        return repository -> repository.setDefaultMaxInactiveInterval(timeout);
    }
}
