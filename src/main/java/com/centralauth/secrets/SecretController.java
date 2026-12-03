package com.centralauth.secrets;

import com.centralauth.config.OpenApiConfig;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/**
 * Secrets for admins: write-only. You can see whether a secret is set and when, never its value.
 * ROLE_ADMIN only (/api/admin/** in SecurityConfig), plus the admin's own password on every change.
 */
@RestController
@RequestMapping("/api/admin/secrets")
@Tag(name = "Admin secrets", description = "Encrypted, write-only secrets")
@SecurityRequirement(name = OpenApiConfig.CENTRAL_LOGIN)
@SecurityRequirement(name = OpenApiConfig.BEARER_TOKEN)
@ApiResponse(responseCode = "403", description = "Not an admin, or wrong password")
public class SecretController {

    public record SetSecret(String value, String currentPassword) {
    }

    public record ClearSecret(String currentPassword) {
    }

    private final SecretService secrets;

    public SecretController(SecretService secrets) {
        this.secrets = secrets;
    }

    @Operation(summary = "Status of every secret", description = "Set or not, from the database or the environment, a hint like …x9f2, who changed it. Never the values.")
    @GetMapping
    public List<SecretService.SecretStatus> all() {
        return secrets.statuses();
    }

    @Operation(summary = "Set a secret", description = "Needs your password in currentPassword. Stored encrypted. 400 too short, 403 wrong password, 409 no encryption key on the server.")
    @PutMapping("/{name}")
    public SecretService.SecretStatus set(@PathVariable String name, @RequestBody SetSecret body, Authentication admin) {
        return secrets.set(secretName(name), body.value(), admin.getName(), body.currentPassword());
    }

    @Operation(summary = "Remove a stored secret", description = "The environment variable is used again (if set). Needs your password.")
    @PostMapping("/{name}/clear")
    public SecretService.SecretStatus clear(@PathVariable String name, @RequestBody ClearSecret body, Authentication admin) {
        return secrets.clear(secretName(name), admin.getName(), body.currentPassword());
    }

    private static SecretName secretName(String name) {
        return SecretName.fromKey(name).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
                "Unknown secret " + name + ". Known: google-client-secret, monitoring-password"));
    }
}
