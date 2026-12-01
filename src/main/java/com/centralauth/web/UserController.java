package com.centralauth.web;

import com.centralauth.config.OpenApiConfig;
import com.centralauth.user.User;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import com.centralauth.user.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Endpoints for logged-in users.
 */
@RestController
@RequestMapping("/api/users")
@Tag(name = "Users", description = "The signed-in user, and user management for admins")
@SecurityRequirement(name = OpenApiConfig.CENTRAL_LOGIN)
@SecurityRequirement(name = OpenApiConfig.BEARER_TOKEN)
@ApiResponse(responseCode = "401", description = "No token, or the token is invalid or expired")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    /** The currently logged-in user, as stored in MongoDB. Works for all login types. */
    @Operation(summary = "My profile", description = "The signed-in user as stored in MongoDB. Any signed-in user.")
    @GetMapping("/me")
    public ResponseEntity<User> me(Authentication authentication) {
        return currentUser(authentication)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    /**
     * Set or change MY password, e.g. { "currentPassword": "…", "newPassword": "…" } (204).
     * currentPassword is only needed when the account already has a password. The user id comes from the token.
     */
    @Operation(summary = "Set or change my password", description = "No password yet (Google user): only newPassword. Has a password: currentPassword is needed too. At least 8 characters. 204 done, 400 refused.")
    @PutMapping("/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void setMyPassword(@RequestBody PasswordRequest body, Authentication authentication) {
        userService.setPassword(authentication.getName(), body.currentPassword(), body.newPassword());
    }

    /** All registered users. Admin only (see SecurityConfig). */
    @Operation(summary = "All users (admin)", description = "Needs ROLE_ADMIN, else 403.")
    @GetMapping
    public List<User> all() {
        return userService.findAll();
    }

    /** One user by MongoDB id. */
    @Operation(summary = "One user (admin)", description = "Needs ROLE_ADMIN. 404 when the id is unknown.")
    @GetMapping("/{id}")
    public ResponseEntity<User> byId(@PathVariable String id) {
        return userService.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    /** Change a user's roles, e.g. { "roles": ["ROLE_USER", "ROLE_ADMIN"] }. Admin only. See UserService.changeRoles. */
    @Operation(summary = "Change a user's roles (admin)", description = "ROLE_USER is always kept. 400 for an unknown role, your own admin role, the last admin, or an invited user who has not signed in yet.")
    @PutMapping("/{id}/roles")
    public User changeRoles(@PathVariable String id, @RequestBody RolesRequest body, Authentication authentication) {
        return userService.changeRoles(authentication.getName(), id, body.roles());
    }

    /** The roles an admin can give, e.g. ["ROLE_USER", "ROLE_ADMIN"] (app.roles). */
    @Operation(summary = "Roles an admin can give (admin)", description = "From APP_ROLES, e.g. [\"ROLE_USER\", \"ROLE_ADMIN\"].")
    @GetMapping("/roles")
    public Set<String> availableRoles() {
        return userService.getAvailableRoles();
    }

    /** Invite an email (sign-up is by invitation by default). 201 with the invited user, 409 if it exists. Admin only. */
    @Operation(summary = "Invite an email (admin)", description = "With SIGNUP_MODE=invite only invited emails can sign up. 201 created, 400 invalid email, 409 already exists.")
    @PostMapping("/invitations")
    @ResponseStatus(HttpStatus.CREATED)
    public User invite(@RequestBody InviteRequest body, Authentication authentication) {
        return userService.invite(authentication.getName(), body.email());
    }

    record RolesRequest(Set<String> roles) {}
    record InviteRequest(String email) {}
    record PasswordRequest(String currentPassword, String newPassword) {}

    /**
     * Remove a user. Returns 204 when removed, 404 if not found,
     * 400 if you try to remove your own account. Admin only (see SecurityConfig).
     */
    @Operation(summary = "Remove a user or cancel an invitation (admin)", description = "204 removed, 400 for yourself, 404 unknown. The removed user gets no new tokens.")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id, Authentication authentication) {
        String myId = currentUser(authentication).map(User::getId).orElse(null);
        if (id.equals(myId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot remove your own account");
        }

        if (userService.findById(id).isEmpty()) {
            return ResponseEntity.notFound().build();
        }

        userService.removeUser(authentication.getName(), id);   // the removed user gets no new tokens (see TokenClaims)
        return ResponseEntity.noContent().build();
    }

    /** Finds the signed-in user in MongoDB. The token's "sub" (the authentication name) is the user id. */
    private Optional<User> currentUser(Authentication authentication) {
        return userService.findById(authentication.getName());
    }
}
