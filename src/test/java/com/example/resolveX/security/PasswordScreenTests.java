package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;

class PasswordScreenTests {

    private static final String EMAIL = "jordan.smith@example.com";

    private final PasswordScreen screen = new PasswordScreen();

    @Test
    void bundledBreachListIsLoaded() {
        assertTrue(screen.size() > 10_000, "the bundled list has about eleven thousand entries, was " + screen.size());
    }

    @Test
    void leakedPasswordsAreRefusedWhateverTheirCase() {
        assertRefused(PasswordScreen.BREACHED, "iloveyouforever");
        assertRefused(PasswordScreen.BREACHED, "ILoveYouForever");
        assertRefused(PasswordScreen.BREACHED, "passwordpassword");
    }

    @Test
    void repetitiveOrSequentialPasswordsAreRefused() {
        assertRefused(PasswordScreen.BREACHED, "aaaaaaaaaaaaaaaa");
        assertRefused(PasswordScreen.PREDICTABLE, "vvvvvvvvvvvvvvvvvvvv");
        assertRefused(PasswordScreen.PREDICTABLE, "hellohellohello");
        assertRefused(PasswordScreen.PREDICTABLE, "kq7kq7kq7kq7kq7");
        assertRefused(PasswordScreen.PREDICTABLE, "password12345678");
        assertRefused(PasswordScreen.PREDICTABLE, "zyxwvutsrqponmlk");
        assertRefused(PasswordScreen.PREDICTABLE, "qwertyuiop-mydog");
    }

    @Test
    void passwordsBuiltOnTheServiceOrTheUsersEmailNameAreRefused() {
        assertRefused(PasswordScreen.CONTAINS_CONTEXT, "my-ResolveX-login-2026");
        assertRefused(PasswordScreen.CONTAINS_CONTEXT, "correct-jordan.smith-horse");
        // Very short email names would refuse too many ordinary passwords, so they are not checked.
        assertEquals(Optional.empty(), screen.problemWith("always-a-calm-river", "al@example.com"));
    }

    @Test
    void unpredictablePasswordsAreAccepted() {
        for (String password : new String[] {
                "correct horse battery staple", "tangerine-lighthouse-47", "amber-otter-violin-91",
                "a-sufficiently-long-password"}) {
            assertEquals(Optional.empty(), screen.problemWith(password, EMAIL), password);
        }
    }

    @Test
    void anEmptyListStopsStartupRatherThanAcceptingEverything() {
        ByteArrayResource empty = new ByteArrayResource("\n".getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalStateException.class, () -> new PasswordScreen(empty));
    }

    private void assertRefused(String expectedProblem, String password) {
        assertEquals(Optional.of(expectedProblem), screen.problemWith(password, EMAIL), password);
    }
}
