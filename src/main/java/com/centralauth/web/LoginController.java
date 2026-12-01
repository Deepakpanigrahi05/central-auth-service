package com.centralauth.web;

import com.centralauth.auth.LocalUserDetailsService;
import com.centralauth.user.User;
import com.centralauth.user.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import io.swagger.v3.oas.annotations.Hidden;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;

/**
 * The central login pages: sign in, sign up and a small home page.
 * POST /login (email + password) and /oauth2/authorization/{google|keycloak} are handled by Spring Security.
 */
@Controller
@Hidden   // HTML pages, not part of the API documentation
public class LoginController {

    /** A "Continue with …" button on the login page. */
    public record Provider(String id, String name) {
    }

    private final UserService userService;
    private final LocalUserDetailsService localUsers;
    private final ClientRegistrationRepository providers;
    private final String portalUrl;
    private final RequestCache requestCache = new HttpSessionRequestCache();
    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    public LoginController(UserService userService, LocalUserDetailsService localUsers,
                           ClientRegistrationRepository providers, @Value("${app.portal-url}") String portalUrl) {
        this.userService = userService;
        this.localUsers = localUsers;
        this.providers = providers;
        this.portalUrl = portalUrl;
    }

    @GetMapping("/login")
    public String login(HttpSession session, Model model) {
        // The reason of the last failed sign-in (Spring Security keeps it in the session)
        Object failure = session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        session.removeAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        if (failure instanceof AuthenticationException e) model.addAttribute("error", friendly(e));
        model.addAttribute("providers", providerButtons());
        return "login";
    }

    @GetMapping("/register")
    public String registerForm(Model model) {
        model.addAttribute("providers", providerButtons());
        return "register";
    }

    @PostMapping("/register")
    public String register(@RequestParam String name, @RequestParam String email, @RequestParam String password,
                           HttpServletRequest request, HttpServletResponse response, Model model) {
        try {
            userService.registerLocal(name, email, password);
        } catch (ResponseStatusException e) {
            model.addAttribute("error", e.getReason());
            model.addAttribute("name", name);
            model.addAttribute("email", email);
            model.addAttribute("providers", providerButtons());
            return "register";
        }

        // Sign the new user in right away (same as a successful email + password login)
        UserDetails details = localUsers.loadUserByUsername(email);
        Authentication login = UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities());
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(login);
        SecurityContextHolder.setContext(context);
        request.getSession(true);
        request.changeSessionId();                                  // new session id after sign-in
        securityContextRepository.saveContext(context, request, response);

        // Continue to the app that sent the user here, or to the home page
        SavedRequest saved = requestCache.getRequest(request, response);
        requestCache.removeRequest(request, response);
        return "redirect:" + (saved != null ? saved.getRedirectUrl() : "/");
    }

    /** Shown when someone signs in directly at the central login (not coming from an app). */
    @GetMapping("/")
    public String home(Authentication login, Model model) {
        User user = userService.findById(login.getName()).orElse(null);
        model.addAttribute("user", user);
        model.addAttribute("portalUrl", portalUrl);
        return "home";
    }

    private List<Provider> providerButtons() {
        List<Provider> buttons = new ArrayList<>();
        if (providers instanceof Iterable<?> all) {
            for (Object item : all) {
                ClientRegistration registration = (ClientRegistration) item;
                String id = registration.getRegistrationId();
                String label = "google".equals(id) ? "Google" : registration.getClientName();
                buttons.add(new Provider(id, label));
            }
        }
        return buttons;
    }

    private static String friendly(AuthenticationException e) {
        if (e instanceof BadCredentialsException || e instanceof UsernameNotFoundException) {
            return "Invalid email or password";
        }
        if (e instanceof OAuth2AuthenticationException oauth && oauth.getError().getDescription() != null) {
            return oauth.getError().getDescription();
        }
        return "Sign-in failed. Please try again.";
    }
}
