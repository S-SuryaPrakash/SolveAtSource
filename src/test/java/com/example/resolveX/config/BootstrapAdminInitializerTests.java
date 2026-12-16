package com.example.resolveX.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.AdditionalAnswers.returnsFirstArg;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.PasswordScreen;
import com.example.resolveX.service.AuditService;

@ExtendWith(MockitoExtension.class)
class BootstrapAdminInitializerTests {

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuditService auditService;

    /** Loaded once: the real bundled list, as in production. */
    private static final PasswordScreen PASSWORD_SCREEN = new PasswordScreen();

    @Test
    void passwordOverBcryptByteLimitFailsWithClearMessage() {
        // 37 two-byte characters: short as text, but 74 bytes once UTF-8 encoded.
        String password = "é".repeat(37);
        BootstrapAdminInitializer initializer = initializer(password);
        when(userRepository.existsByRoleAndEnabledTrue(UserRole.ADMIN)).thenReturn(false);

        IllegalStateException exception = assertThrows(IllegalStateException.class, () -> initializer.run(null));

        assertTrue(exception.getMessage().contains("at most 72 bytes"));
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void validPasswordCreatesAdmin() {
        BootstrapAdminInitializer initializer = initializer("a-long-enough-bootstrap-password");
        when(userRepository.existsByRoleAndEnabledTrue(UserRole.ADMIN)).thenReturn(false);
        when(userRepository.save(any(User.class))).then(returnsFirstArg());

        initializer.run(null);

        verify(userRepository).save(any(User.class));
        verify(auditService).record(eq(AuditAction.USER_CREATED), isNull(), isNull(), any());
    }

    @Test
    void placeholderCopiedFromEnvExampleStopsStartup() throws IOException {
        String examplePassword = Files.readAllLines(Path.of(".env.example")).stream()
                .filter(line -> line.startsWith("BOOTSTRAP_ADMIN_PASSWORD="))
                .map(line -> line.substring("BOOTSTRAP_ADMIN_PASSWORD=".length()))
                .findFirst().orElseThrow();

        for (String placeholder : new String[] {examplePassword, "Change-Me-Before-Deploying-2026", "placeholder-for-the-admin-secret"}) {
            assertRefused(placeholder, "BOOTSTRAP_ADMIN_PASSWORD is still a placeholder value; set a long, unique password");
        }
    }

    @Test
    void guessablePasswordStopsStartup() {
        assertRefused("iloveyouforever", "BOOTSTRAP_ADMIN_PASSWORD is not acceptable: " + PasswordScreen.BREACHED);
        assertRefused("qwertyuiop-vault", "BOOTSTRAP_ADMIN_PASSWORD is not acceptable: " + PasswordScreen.PREDICTABLE);
        // The example email is admin@example.com, so its name may not appear in the password.
        assertRefused("admin-tangerine-47", "BOOTSTRAP_ADMIN_PASSWORD is not acceptable: " + PasswordScreen.CONTAINS_CONTEXT);
    }

    @Test
    void settingsNeverPrintThePassword() {
        String printed = new BootstrapAdminProperties(true, "Admin", "admin@example.com", "tangerine-lighthouse-47").toString();
        assertFalse(printed.contains("tangerine-lighthouse-47"), printed);
        assertTrue(printed.contains("password=<redacted>"), printed);
        assertTrue(new BootstrapAdminProperties(false, null, null, null).toString().contains("password=<not set>"));
    }

    private void assertRefused(String password, String expectedMessage) {
        BootstrapAdminInitializer initializer = initializer(password);
        when(userRepository.existsByRoleAndEnabledTrue(UserRole.ADMIN)).thenReturn(false);

        IllegalStateException exception = assertThrows(IllegalStateException.class, () -> initializer.run(null));

        assertEquals(expectedMessage, exception.getMessage(), password);
        verify(userRepository, never()).save(any(User.class));
    }

    private BootstrapAdminInitializer initializer(String password) {
        return new BootstrapAdminInitializer(
                new BootstrapAdminProperties(true, "Admin", "admin@example.com", password),
                userRepository,
                new BCryptPasswordEncoder(4),
                auditService,
                PASSWORD_SCREEN);
    }
}
