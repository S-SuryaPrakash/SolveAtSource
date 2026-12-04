package com.example.resolveX.config;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.AdditionalAnswers.returnsFirstArg;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.service.AuditService;

@ExtendWith(MockitoExtension.class)
class BootstrapAdminInitializerTests {

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuditService auditService;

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

    private BootstrapAdminInitializer initializer(String password) {
        return new BootstrapAdminInitializer(
                new BootstrapAdminProperties(true, "Admin", "admin@example.com", password),
                userRepository,
                new BCryptPasswordEncoder(4),
                auditService);
    }
}
