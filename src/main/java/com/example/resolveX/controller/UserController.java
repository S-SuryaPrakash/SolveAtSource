package com.example.resolveX.controller;

import java.net.URI;
import java.util.List;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import com.example.resolveX.dto.AssignableUserResponse;
import com.example.resolveX.dto.AuthResponse;
import com.example.resolveX.dto.ChangePasswordRequest;
import com.example.resolveX.dto.CreateUserRequest;
import com.example.resolveX.dto.ResetPasswordRequest;
import com.example.resolveX.dto.UpdateUserRequest;
import com.example.resolveX.dto.UserResponse;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.service.PasswordService;
import com.example.resolveX.service.UserService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;

/**
 * User management, restricted to ADMIN in SecurityConfiguration, except the assignable-user
 * directory, which incident supervisors also need, and changing your own password, which every
 * signed-in user can do. Users are disabled rather than deleted because incidents keep references
 * to them.
 */
@RestController
@RequestMapping("/users")
@Tag(name = "Users", description = "User provisioning and maintenance (ADMIN), and changing your own password (any signed-in user)")
public class UserController {

    private final UserService userService;
    private final PasswordService passwordService;

    public UserController(UserService userService, PasswordService passwordService) {
        this.userService = userService;
        this.passwordService = passwordService;
    }

    @GetMapping
    @Operation(summary = "List users")
    public List<UserResponse> getAllUsers() {
        return userService.getAllUsers();
    }

    @GetMapping("/assignable")
    @Operation(summary = "List users incidents can be assigned to",
            description = "ADMIN and INCIDENT_MANAGER. Enabled ADMIN, INCIDENT_MANAGER, and AGENT accounts, sorted by name; "
                    + "use an entry's id as assigneeId in PUT /incidents/{id}/assignee.")
    public List<AssignableUserResponse> getAssignableUsers() {
        return userService.getAssignableUsers();
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get a user by ID")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User found"),
            @ApiResponse(responseCode = "404", description = "User not found", content = @Content)
    })
    public UserResponse getUserById(@PathVariable Long id) {
        return userService.getUserById(id);
    }

    @PostMapping
    @Operation(summary = "Create a user")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "User created", content = @Content(schema = @Schema(implementation = UserResponse.class))),
            @ApiResponse(responseCode = "400", description = "Request validation failed", content = @Content),
            @ApiResponse(responseCode = "409", description = "Email is already in use", content = @Content)
    })
    public ResponseEntity<UserResponse> createUser(@Valid @RequestBody CreateUserRequest request) {
        UserResponse created = userService.createUser(request);
        URI location = ServletUriComponentsBuilder.fromCurrentRequest()
                .path("/{id}")
                .buildAndExpand(created.id())
                .toUri();
        return ResponseEntity.created(location).body(created);
    }

    @PutMapping("/{id}")
    @Operation(summary = "Update a user's name, role, and enabled state")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User updated"),
            @ApiResponse(responseCode = "400", description = "Request validation failed", content = @Content),
            @ApiResponse(responseCode = "404", description = "User not found", content = @Content),
            @ApiResponse(responseCode = "409", description = "Reserved account or last enabled ADMIN", content = @Content)
    })
    public UserResponse updateUser(@PathVariable Long id, @Valid @RequestBody UpdateUserRequest request) {
        return userService.updateUser(id, request);
    }

    @PutMapping("/me/password")
    @Operation(summary = "Change your own password",
            description = "Any signed-in user. Requires your current password. Every session you have open, including the "
                    + "token used for this request, is signed out; the response carries a new access token to continue with. "
                    + "Wrong current passwords count towards the same lockout as failed sign-ins.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Password changed; use the new access token from now on"),
            @ApiResponse(responseCode = "400", description = "Current password is wrong, or the new password is invalid or unchanged", content = @Content),
            @ApiResponse(responseCode = "409", description = "Your password was changed by someone else during the request", content = @Content),
            @ApiResponse(responseCode = "429", description = "Too many wrong current passwords; retry after the Retry-After delay", content = @Content)
    })
    public AuthResponse changeOwnPassword(@Valid @RequestBody ChangePasswordRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        return passwordService.changeOwnPassword(principal, request);
    }

    @PutMapping("/{id}/password")
    @Operation(summary = "Reset another user's password",
            description = "ADMIN only. Sets a new password and signs the user out of every session; they sign in with the new "
                    + "password next. Also clears their failed sign-in count. To change your own password, use PUT /users/me/password.")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Password reset"),
            @ApiResponse(responseCode = "400", description = "Request validation failed", content = @Content),
            @ApiResponse(responseCode = "404", description = "User not found", content = @Content),
            @ApiResponse(responseCode = "409", description = "Your own account, or the reserved Historical Import account", content = @Content)
    })
    public ResponseEntity<Void> resetPassword(@PathVariable Long id, @Valid @RequestBody ResetPasswordRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        passwordService.resetPassword(id, request, principal);
        return ResponseEntity.noContent().build();
    }
}
