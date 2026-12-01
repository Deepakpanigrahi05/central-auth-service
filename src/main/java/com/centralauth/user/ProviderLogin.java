package com.centralauth.user;

/** What a "Continue with Google" sign-in tells us about the person (after Spring checked Google's token). */
public record ProviderLogin(String provider,
                            String subject,
                            String email,
                            boolean emailVerified,
                            String name,
                            String pictureUrl) {
}
