package com.example.resolveX;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

/**
 * Sign-in is ResolveX's own (POST /auth/login with bearer tokens), so Spring Boot's default
 * in-memory user, and the random password it would log at startup, are switched off.
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class ResolveXApplication {

	public static void main(String[] args) {
		SpringApplication.run(ResolveXApplication.class, args);
	}

}
