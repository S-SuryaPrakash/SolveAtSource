package com.example.resolveX.controller;

import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import io.swagger.v3.oas.annotations.security.SecurityRequirements;

@RestController
public class HealthController {

    @GetMapping("/health")
    @SecurityRequirements // Public: no bearer token required.
    public Map<String, String> health() {
        return Map.of("status", "up");
    }
}
