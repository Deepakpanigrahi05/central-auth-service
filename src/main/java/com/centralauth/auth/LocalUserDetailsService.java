package com.centralauth.auth;

import com.centralauth.user.User;
import com.centralauth.user.UserService;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Email + password sign-in on the central login page. Spring checks the password (BCrypt) for us.
 * The signed-in "username" is our MongoDB user id, so it becomes the "sub" of the tokens.
 */
@Service
public class LocalUserDetailsService implements UserDetailsService {

    private final UserService userService;

    public LocalUserDetailsService(UserService userService) {
        this.userService = userService;
    }

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        User user = userService.findLocalUser(email)
                .orElseThrow(() -> new UsernameNotFoundException("Invalid email or password"));
        return org.springframework.security.core.userdetails.User
                .withUsername(user.getId())
                .password(user.getPasswordHash())
                .authorities(user.getRoles().toArray(String[]::new))
                .build();
    }
}
