package com.scamalerts.scam_alerts_web.security;

import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Loads user credentials and RBAC roles from the {@code users} table while enforcing {@code is_active}.
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String identifier) throws UsernameNotFoundException {
        if (identifier == null || identifier.isBlank()) {
            throw new UsernameNotFoundException("Username or email must not be blank");
        }

        User user = userRepository.findByUsernameOrEmail(identifier.trim())
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + identifier));

        // فرض التحقق من تفعيل الحساب (is_active == true) قبل السماح بالمصادقة لمنع دخول الحسابات الموقوفة أو غير المؤكدة بالبريد
        if (!Boolean.TRUE.equals(user.getIsActive())) {
            throw new DisabledException("Account is not verified or has been deactivated");
        }

        return new CustomUserDetails(user);
    }
}
