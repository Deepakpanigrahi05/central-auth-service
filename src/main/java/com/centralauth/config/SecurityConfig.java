package com.centralauth.config;

import com.centralauth.auth.FederatedUserService;
import com.centralauth.monitoring.AuthEvents;
import com.centralauth.user.UserService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.security.servlet.EndpointRequest;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.boot.actuate.info.InfoEndpoint;
import org.springframework.boot.actuate.metrics.export.prometheus.PrometheusScrapeEndpoint;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Four security setups, checked in order:
 *  0. Monitoring (/actuator/**): health and info for everyone, Prometheus with its own password, the rest admins only.
 *  1. OAuth2 / OpenID Connect endpoints (/oauth2/authorize, /oauth2/token, /oauth2/jwks, /userinfo,
 *     /connect/logout, /.well-known/openid-configuration). Not signed in → central login page.
 *  2. Our REST API (/api/**): access tokens only, no session.
 *  3. The central login pages (/login, /register, /): the SSO session lives here.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    /**
     * Monitoring endpoints. Stateless, no login page.
     *  - /actuator/health, /actuator/info: everyone (details of health only for admins)
     *  - /actuator/prometheus: the "monitoring" user with HTTP Basic (MONITORING_PASSWORD), for Prometheus
     *  - everything else (/metrics, /loggers, …): an access token with ROLE_ADMIN
     * HTTP Basic here checks ONLY the monitoring user, never the app's users.
     */
    @Bean
    @Order(0)
    public SecurityFilterChain actuator(HttpSecurity http, JwtDecoder jwtDecoder,
                                        @Value("${app.monitoring.password:}") String monitoringPassword) throws Exception {
        JwtAuthenticationProvider tokens = new JwtAuthenticationProvider(jwtDecoder);
        tokens.setJwtAuthenticationConverter(rolesFromToken());

        http
            .securityMatcher(EndpointRequest.toAnyEndpoint())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(EndpointRequest.to(HealthEndpoint.class, InfoEndpoint.class)).permitAll()
                .requestMatchers(EndpointRequest.to(PrometheusScrapeEndpoint.class)).hasRole("MONITORING")
                .anyRequest().hasRole("ADMIN"))
            .httpBasic(Customizer.withDefaults())
            .authenticationManager(new ProviderManager(monitoringUser(monitoringPassword)))
            .oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.authenticationManager(new ProviderManager(tokens))))
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(csrf -> csrf.disable());
        return http.build();
    }

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServer(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServer = OAuth2AuthorizationServerConfigurer.authorizationServer();
        http
            .securityMatcher(authorizationServer.getEndpointsMatcher())
            .with(authorizationServer, server -> server.oidc(Customizer.withDefaults()))   // id_token, /userinfo, logout
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .exceptionHandling(ex -> ex.defaultAuthenticationEntryPointFor(
                    new LoginUrlAuthenticationEntryPoint("/login"),                         // a browser → login page
                    new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
            .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()))                // /userinfo takes an access token
            .cors(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain api(HttpSecurity http) throws Exception {
        http
            .securityMatcher("/api/**")
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/public/**").permitAll()
                .requestMatchers("/api/users/me", "/api/users/me/password").authenticated() // any signed-in user: own profile, own password
                .requestMatchers("/api/users", "/api/users/**").hasRole("ADMIN")    // list / view / remove users
                .anyRequest().authenticated())
            .oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.jwtAuthenticationConverter(rolesFromToken())))
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(csrf -> csrf.disable())                                           // token in a header, no cookies
            .cors(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain loginPages(HttpSecurity http,
                                          ClientRegistrationRepository providers,
                                          FederatedUserService federatedUserService,
                                          UserService userService,
                                          AuthEvents events) throws Exception {
        // After signing in, go back to where the user came from (usually an app's /oauth2/authorize request)
        SavedRequestAwareAuthenticationSuccessHandler continueToApp = new SavedRequestAwareAuthenticationSuccessHandler();
        // After a failure, back to the login page, which shows the message
        SimpleUrlAuthenticationFailureHandler backToLogin = new SimpleUrlAuthenticationFailureHandler("/login?error");

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/register", "/css/**", "/js/**", "/error", "/favicon.ico").permitAll()
                .requestMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**").permitAll()   // API docs (SWAGGER_ENABLED)
                .anyRequest().authenticated())
            .formLogin(form -> form
                .loginPage("/login")                                               // email + password
                .successHandler((request, response, login) -> {
                    userService.recordLogin(login.getName());
                    events.loginSucceeded("local", login.getName(), request.getRemoteAddr());
                    continueToApp.onAuthenticationSuccess(request, response, login);
                })
                .failureHandler((request, response, error) -> {
                    events.loginFailed("local", reason(error), request.getParameter("username"), request.getRemoteAddr());
                    backToLogin.onAuthenticationFailure(request, response, error);
                }))
            .oauth2Login(oauth -> oauth                                            // "Continue with Google" button
                .loginPage("/login")
                .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(withPkce(providers)))
                .userInfoEndpoint(userInfo -> userInfo.oidcUserService(federatedUserService))
                .successHandler((request, response, login) -> {
                    events.loginSucceeded("google", login.getName(), request.getRemoteAddr());
                    continueToApp.onAuthenticationSuccess(request, response, login);
                })
                .failureHandler((request, response, error) -> {
                    events.loginFailed("google", reason(error), null, request.getRemoteAddr());
                    backToLogin.onAuthenticationFailure(request, response, error);
                }))
            .logout(logout -> logout.logoutSuccessUrl("/login?logout"));
        return http.build();
    }

    /** A short code for the metrics, e.g. bad_credentials, signup_not_allowed, invalid_token_response. */
    private static String reason(AuthenticationException error) {
        if (error instanceof BadCredentialsException) return "bad_credentials";
        if (error instanceof OAuth2AuthenticationException oauth) return oauth.getError().getErrorCode();
        return "other";
    }

    /** The only user of HTTP Basic: "monitoring" (Prometheus). No password set → nobody can read /actuator/prometheus. */
    private static DaoAuthenticationProvider monitoringUser(String password) {
        PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        InMemoryUserDetailsManager users = new InMemoryUserDetailsManager();
        if (!password.isBlank()) {
            users.createUser(User.withUsername("monitoring").password(encoder.encode(password)).roles("MONITORING").build());
        }
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(users);
        provider.setPasswordEncoder(encoder);
        return provider;
    }

    /** The token's "roles" claim (e.g. ["ROLE_USER", "ROLE_ADMIN"]) becomes Spring authorities. */
    private JwtAuthenticationConverter rolesFromToken() {
        JwtGrantedAuthoritiesConverter roles = new JwtGrantedAuthoritiesConverter();
        roles.setAuthoritiesClaimName("roles");
        roles.setAuthorityPrefix("");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(roles);
        return converter;
    }

    /** PKCE on our requests to Google (safer, and some providers require it). */
    private DefaultOAuth2AuthorizationRequestResolver withPkce(ClientRegistrationRepository providers) {
        DefaultOAuth2AuthorizationRequestResolver resolver =
                new DefaultOAuth2AuthorizationRequestResolver(providers, "/oauth2/authorization");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        return resolver;
    }

    /** Browser apps (other origins) may call the token endpoint, /userinfo and /api/**. */
    @Bean
    public CorsConfigurationSource corsConfigurationSource(@Value("${app.cors.allowed-origins}") String[] allowedOrigins) {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of(allowedOrigins));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
