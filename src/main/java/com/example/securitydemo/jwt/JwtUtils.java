package com.example.securitydemo.jwt;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.servlet.http.HttpServletRequest;
import java.security.Key;
import java.util.Date;

@Component
public class JwtUtils {

    private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);

    // 🔐 Secret Key (minimum 32 characters for HS256)
    private static final String JWT_SECRET =
            "myJwtSecretKeyForSpringBootSecurityDemo12345";

    // ⏳ Token validity (1 hour)
    private static final long JWT_EXPIRATION_MS = 60 * 60 * 1000;

    // ===================== 1️⃣ GET JWT FROM HEADER =====================
    public String getJwtFromHeader(HttpServletRequest request) {

        String bearerToken = request.getHeader("Authorization");
        logger.info("Authorization Header: {}", bearerToken);

        if (bearerToken != null && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7); // remove "Bearer "
        }
        return null;
    }

    // ===================== 2️⃣ GENERATE SIGNING KEY =====================
    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(JWT_SECRET.getBytes());
    }

    // ===================== 3️⃣ GENERATE JWT TOKEN =====================
    public String generateTokenFromUsername(UserDetails userDetails) {

        String username = userDetails.getUsername();

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + JWT_EXPIRATION_MS))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    // ===================== 4️⃣ EXTRACT USERNAME =====================
    public String getUsernameFromJwtToken(String token) {

        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }

    // ===================== 5️⃣ VALIDATE JWT =====================
    public boolean validateJwtToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token);

            return true;

        } catch (SecurityException e) {
            // Invalid signature
            logger.error("Invalid JWT signature: {}", e.getMessage());

        } catch (MalformedJwtException e) {
            // Token structure is wrong
            logger.error("Invalid JWT token (malformed): {}", e.getMessage());

        } catch (ExpiredJwtException e) {
            // Token is expired
            logger.error("JWT token is expired: {}", e.getMessage());

        } catch (UnsupportedJwtException e) {
            // Unsupported JWT format
            logger.error("JWT token is unsupported: {}", e.getMessage());

        } catch (IllegalArgumentException e) {
            // Empty or null token
            logger.error("JWT claims string is empty: {}", e.getMessage());
        }

        return false;
    }

}
