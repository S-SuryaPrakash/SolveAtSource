package com.example.resolveX.support;

import java.util.Locale;

import org.springframework.security.crypto.password.PasswordEncoder;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtService;

/** Creates (once) an enabled test account per role and issues real access tokens for it. */
public final class TestAccessTokens {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public TestAccessTokens(UserRepository userRepository, PasswordEncoder passwordEncoder, JwtService jwtService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    /** Returns an {@code Authorization} header value for the test account with the given role. */
    public String bearer(UserRole role) {
        return "Bearer " + jwtService.generateAccessToken(user(role));
    }

    /** Returns an {@code Authorization} header value for the given account. */
    public String bearer(User user) {
        return "Bearer " + jwtService.generateAccessToken(user);
    }

    public User user(UserRole role) {
        return user(role, role.name().toLowerCase(Locale.ROOT));
    }

    /** Returns a distinct test account per name, e.g. a second AGENT for cross-user checks. */
    public User user(UserRole role, String name) {
        String email = name.toLowerCase(Locale.ROOT) + "@test.resolvex.local";
        return userRepository.findByEmail(email).orElseGet(() -> userRepository.save(
                new User("Test " + name, email, passwordEncoder.encode("test-password-" + name), role)));
    }
}
