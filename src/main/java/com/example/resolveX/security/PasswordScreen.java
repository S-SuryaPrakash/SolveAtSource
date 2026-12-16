package com.example.resolveX.security;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;

/**
 * Rejects new passwords that meet the length rule but are still easy to guess, as NIST SP 800-63B
 * recommends: passwords from breach corpora, repetitive or sequential ones, and ones built on the
 * service name or the user's own email name. Applied wherever a password is set (account creation,
 * changing your own, administrator reset); sign-in is not affected.
 *
 * <p>The breach list is bundled (see {@code security/breached-passwords.NOTICE.txt}), so the check
 * works offline and no part of any password leaves the server.</p>
 */
@Component
public class PasswordScreen {

    public static final String BREACHED = "This password appears in lists of leaked passwords; choose a different one";
    public static final String PREDICTABLE =
            "This password is too predictable (repeated or sequential characters); choose a different one";
    public static final String CONTAINS_CONTEXT =
            "This password must not contain the service name or the name in your email address";

    static final String DEFAULT_LIST = "security/breached-passwords.txt";

    /** Runs a guesser tries first: alphabet, digits, and keyboard rows, each also read backwards. */
    private static final List<String> SEQUENCES = List.of(
            "abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
            "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p");
    private static final String SERVICE_NAME = "resolvex";
    /** Shorter email names (for example "al") occur inside too many ordinary words to be refused. */
    private static final int MIN_CONTEXT_WORD_LENGTH = 4;

    private final Set<String> breached;

    public PasswordScreen() {
        this(new ClassPathResource(DEFAULT_LIST));
    }

    PasswordScreen(Resource breachList) {
        this.breached = load(breachList);
    }

    /**
     * Why the password should be refused, or empty if it is acceptable.
     *
     * @param email the account's email address, whose name part the password must not contain
     */
    public Optional<String> problemWith(String password, String email) {
        String lower = password.toLowerCase(Locale.ROOT);
        if (breached.contains(lower)) {
            return Optional.of(BREACHED);
        }
        if (isRepetitive(lower) || longestSequentialRun(lower) * 2 >= lower.length()) {
            return Optional.of(PREDICTABLE);
        }
        if (lower.contains(SERVICE_NAME) || containsEmailName(lower, email)) {
            return Optional.of(CONTAINS_CONTEXT);
        }
        return Optional.empty();
    }

    int size() {
        return breached.size();
    }

    /** One short chunk repeated to fill the password, such as "hellohellohello" or "ababab...". */
    private static boolean isRepetitive(String password) {
        int length = password.length();
        for (int period = 1; period <= length / 2; period++) {
            boolean repeats = true;
            for (int i = period; i < length && repeats; i++) {
                repeats = password.charAt(i) == password.charAt(i - period);
            }
            if (repeats) {
                return true;
            }
        }
        return false;
    }

    /** Length of the longest part of the password that is a run from {@link #SEQUENCES}. */
    private static int longestSequentialRun(String password) {
        int longest = 0;
        for (String sequence : SEQUENCES) {
            longest = Math.max(longest, longestCommonRun(password, sequence));
            longest = Math.max(longest, longestCommonRun(password, new StringBuilder(sequence).reverse().toString()));
        }
        return longest;
    }

    private static int longestCommonRun(String a, String b) {
        int longest = 0;
        int[] previous = new int[b.length() + 1];
        for (int i = 1; i <= a.length(); i++) {
            int[] current = new int[b.length() + 1];
            for (int j = 1; j <= b.length(); j++) {
                if (a.charAt(i - 1) == b.charAt(j - 1)) {
                    current[j] = previous[j - 1] + 1;
                    longest = Math.max(longest, current[j]);
                }
            }
            previous = current;
        }
        return longest;
    }

    private static boolean containsEmailName(String password, String email) {
        if (email == null) {
            return false;
        }
        int at = email.indexOf('@');
        String name = (at < 0 ? email : email.substring(0, at)).toLowerCase(Locale.ROOT);
        return name.length() >= MIN_CONTEXT_WORD_LENGTH && password.contains(name);
    }

    private static Set<String> load(Resource breachList) {
        Set<String> entries = new HashSet<>();
        try (InputStream input = breachList.getInputStream();
                BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isEmpty()) {
                    entries.add(line.toLowerCase(Locale.ROOT));
                }
            }
        } catch (IOException exception) {
            throw new UncheckedIOException("Cannot read the breached-password list " + breachList, exception);
        }
        if (entries.isEmpty()) {
            // Fail at startup rather than silently accepting every password.
            throw new IllegalStateException("The breached-password list " + breachList + " is empty");
        }
        return Set.copyOf(entries);
    }
}
