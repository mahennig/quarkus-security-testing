package io.github.mahennig.securitytesting.example;

import jakarta.enterprise.event.Observes;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import io.quarkus.runtime.LaunchMode;
import io.quarkus.runtime.StartupEvent;

/**
 * The {@code insecure-demo} profile deliberately weakens the application so that the test suite
 * can prove it turns red. This guard makes sure that profile never runs outside of tests.
 */
public class InsecureDemoGuard {

    void onStart(@Observes StartupEvent event,
            @ConfigProperty(name = "notes.insecure-demo.enabled", defaultValue = "false") boolean insecureDemo) {
        if (insecureDemo && LaunchMode.current() != LaunchMode.TEST) {
            throw new IllegalStateException(
                    "The insecure-demo profile is only allowed in tests, but the launch mode is " + LaunchMode.current());
        }
    }
}
