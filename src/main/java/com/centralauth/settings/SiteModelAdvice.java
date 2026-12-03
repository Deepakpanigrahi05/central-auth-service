package com.centralauth.settings;

import com.centralauth.web.LoginController;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/** Gives the sign-in pages the current settings as "site" (footer, Google verification tag). */
@ControllerAdvice(assignableTypes = LoginController.class)
public class SiteModelAdvice {

    private final SettingsService settings;

    public SiteModelAdvice(SettingsService settings) {
        this.settings = settings;
    }

    @ModelAttribute("site")
    public AppSettings site() {
        return settings.get();
    }
}
