package com.centralauth.settings;

import com.centralauth.audit.AuditEntry;
import com.centralauth.audit.AuditLog;
import com.centralauth.config.OpenApiConfig;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

/** Admin screens of the Account portal: settings and the audit log. ROLE_ADMIN only (see SecurityConfig). */
@RestController
@RequestMapping("/api/admin")
@Tag(name = "Admin settings", description = "Settings that admins change without a redeploy")
@SecurityRequirement(name = OpenApiConfig.CENTRAL_LOGIN)
@SecurityRequirement(name = OpenApiConfig.BEARER_TOKEN)
@ApiResponse(responseCode = "403", description = "Not an admin")
public class SettingsController {

    /** What the settings screen shows: the values, and who changed them last. */
    public record SettingsView(AppSettings values, Instant updatedAt, String updatedBy) {
        static SettingsView of(StoredSettings stored) {
            return new SettingsView(stored.getValues(), stored.getUpdatedAt(), stored.getUpdatedBy());
        }
    }

    private final SettingsService settings;
    private final AuditLog audit;

    public SettingsController(SettingsService settings, AuditLog audit) {
        this.settings = settings;
        this.audit = audit;
    }

    @Operation(summary = "Current settings")
    @GetMapping("/settings")
    public SettingsView get() {
        return SettingsView.of(settings.current());
    }

    @Operation(summary = "Change settings", description = "Takes effect at once on this server, within 30 s on others. 400 invalid, 409 changed by someone else meanwhile.")
    @PutMapping("/settings")
    public SettingsView update(@RequestBody AppSettings values, Authentication admin) {
        return SettingsView.of(settings.update(values, admin.getName()));
    }

    @Operation(summary = "Audit log", description = "The latest 100 admin changes, newest first. Never contains secret values.")
    @GetMapping("/audit")
    public List<AuditEntry> auditLog() {
        return audit.latest();
    }
}
