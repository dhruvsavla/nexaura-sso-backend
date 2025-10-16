package com.example.nexaura.controller;

import java.util.HashMap;
import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.example.nexaura.service.JwtService;

@RestController
public class ClientController {

    private final JwtService jwtService;

    public ClientController(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @GetMapping("/api/auth/token")
    public ResponseEntity<Map<String,String>> getToken(OAuth2AuthenticationToken auth) {
        if (auth == null) return ResponseEntity.status(401).body(Map.of("error","not authenticated"));
        String jwt = jwtService.generateToken(auth);
        return ResponseEntity.ok(Map.of("token", jwt));
    }

    @PostMapping("/exchange-token")
    public ResponseEntity<?> exchangeToken(@RequestBody Map<String, String> body) {
        String token = body.get("token");
        try {
            jwtService.validate(token);
            return ResponseEntity.ok(Map.of("message", "Token valid"));
        } catch (Exception e) {
            return ResponseEntity.status(401).body(Map.of("error", "Invalid token"));
        }
    }

    @GetMapping("/getClientInfo")
    public Map<String, Object> getClientInfo(@AuthenticationPrincipal OAuth2User principal) {
        if (principal != null) {
            return principal.getAttributes();
        }
        return new HashMap<>();
    }
}
