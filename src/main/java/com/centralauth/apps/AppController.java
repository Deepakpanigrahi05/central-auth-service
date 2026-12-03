 package com.centralauth.apps;

import com.centralauth.config.OpenApiConfig;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Apps that use the central login. ROLE_ADMIN only (/api/admin/** in SecurityConfig). */
@RestController
@RequestMapping("/api/admin/apps")
@Tag(name = "Admin apps", description = "Apps (OAuth clients) that sign in through the central login")
@SecurityRequirement(name = OpenApiConfig.CENTRAL_LOGIN)
@SecurityRequirement(name = OpenApiConfig.BEARER_TOKEN)
@ApiResponse(responseCode = "403", description = "Not an admin")
public class AppController {

    private final AppService apps;

    public AppController(AppService apps) {
        this.apps = apps;
    }

    @Operation(summary = "All apps")
    @GetMapping
    public List<App> all() {
        return apps.findAll();
    }

    @Operation(summary = "One app")
    @GetMapping("/{clientId}")
    public App one(@PathVariable String clientId) {
        return apps.get(clientId);
    }

    @Operation(summary = "Add an app", description = "Browser app: no secret, PKCE. Works at once. 400 invalid, 409 client id used.")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public App create(@RequestBody AppRequest request, Authentication admin) {
        return apps.create(request, admin.getName());
    }

    @Operation(summary = "Change an app", description = "Everything except the client id. 400 invalid, 404 unknown, 409 changed meanwhile.")
    @PutMapping("/{clientId}")
    public App update(@PathVariable String clientId, @RequestBody AppRequest request, Authentication admin) {
        return apps.update(clientId, request, admin.getName());
    }

    @Operation(summary = "Remove an app", description = "Sign-in stops at once; issued tokens expire normally. The Account portal can't be removed.")
    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable String clientId, Authentication admin) {
        apps.delete(clientId, admin.getName());
    }
}
