package com.example.securitydemo.jwt;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

@Component
public class AuthTokenFilter extends OncePerRequestFilter {

    private static final Logger logger =
            LoggerFactory.getLogger(AuthTokenFilter.class);

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        try {
            // 1️⃣ JWT extract
            String jwt = jwtUtils.getJwtFromHeader(request);

            // 2️⃣ Validate
            if (jwt != null && jwtUtils.validateJwtToken(jwt)) {

                // 3️⃣ Username
                String username = jwtUtils.getUsernameFromJwtToken(jwt);

                // 4️⃣ Load user from DB
                UserDetails userDetails =
                        userDetailsService.loadUserByUsername(username);

                // 5️⃣ Create authentication
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null,
                                userDetails.getAuthorities()
                        );

                authentication.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // 6️⃣ Set security context
                SecurityContextHolder.getContext()
                        .setAuthentication(authentication);

                logger.debug("Authenticated user: {}", username);
            }
        } catch (Exception e) {
            logger.error("Cannot set user authentication", e);
        }

        // 7️⃣ Continue request
        filterChain.doFilter(request, response);
    }
}
