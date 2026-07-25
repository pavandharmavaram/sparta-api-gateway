package com.training.apigateway.config;

import com.training.apigateway.auth.entity.User;
import com.training.apigateway.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Self-service registration always assigns role=USER (see AuthService) -
 * allowing callers to pick their own role at signup is a well-known
 * anti-pattern. This seeds exactly one ADMIN account on first boot so the
 * system is usable out of the box; further admins are provisioned by an
 * existing admin, not by public registration.
 */
@Component
@RequiredArgsConstructor
public class AdminSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${app.admin.email:admin@example.com}")
    private String adminEmail;

    @Value("${app.admin.password:Admin@123}")
    private String adminPassword;

    @Value("${app.admin.name:Admin User}")
    private String adminName;

    @Override
    public void run(String... args) {
        if (userRepository.existsByRole("ADMIN")) {
            return;
        }
        User admin = User.builder()
                .email(adminEmail)
                .name(adminName)
                .passwordHash(passwordEncoder.encode(adminPassword))
                .role("ADMIN")
                .build();
        userRepository.save(admin);
        log.info("Seeded default admin account ({})", adminEmail);
    }
}
