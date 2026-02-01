package com.example.securitydemo.Controller;

import com.example.securitydemo.jwt.LoginRequest;
import com.example.securitydemo.jwt.JwtUtils;
import com.example.securitydemo.jwt.ResponseRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/auth")
public class SecurityController {

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtUtils jwtUtils;

    // ✅ Health check
    @GetMapping("/test")
    public String test() {
        return "Now  AApplication is running fine ✅";
    }

    // 🔒 Secured endpoint
    @GetMapping("/secure")
    public String secure() {
        return "This is secured endpoint 🔒";
    }

    // 👤 USER role
    @GetMapping("/user")
    @PreAuthorize("hasRole('USER')")
    public String userEndPoint() {
        return "Hello, User";
    }

    // 👑 ADMIN role
    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String adminEndPoint() {
        return "Hello, Admin";
    }



    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest) {

        // 1️⃣ Authenticate user
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        loginRequest.getUsername(),
                        loginRequest.getPassword()
                )
        );

        // 2️⃣ Set security context
        SecurityContextHolder.getContext().setAuthentication(authentication);

        // 3️⃣ Extract UserDetails
        UserDetails userDetails =
                (UserDetails) authentication.getPrincipal();

        // 4️⃣ Generate JWT
        String jwtToken =
                jwtUtils.generateTokenFromUsername(userDetails);

        // 5️⃣ Extract roles
        List<String> roles = userDetails.getAuthorities()
                .stream()
                .map(auth -> auth.getAuthority())
                .collect(Collectors.toList());

        // 6️⃣ Build response DTO
        ResponseRequest response = new ResponseRequest(
                jwtToken,                    // ✅ token first
                userDetails.getUsername(),   // ✅ username second
                roles
        );

        return ResponseEntity.ok(response);
    }
}


