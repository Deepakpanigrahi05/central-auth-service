package com.centralauth.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Endpoints that do not need login.
 */
@RestController
@RequestMapping("/api/public")
@Tag(name = "Public", description = "No sign-in needed")
public class PublicController {

    @Operation(summary = "Is the service running?")
    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "service", "central-auth-service");
    }

    /** Where apps find the central login. All OAuth2 / OpenID Connect details are in the discovery document. */
    @Operation(summary = "Where apps find the central login")
    @GetMapping("/providers")
    public Map<String, Object> providers() {
        return Map.of(
                "loginPage", "/login",
                "signInOptions", List.of("local", "google"),
                "discovery", "/.well-known/openid-configuration");
    }
}
