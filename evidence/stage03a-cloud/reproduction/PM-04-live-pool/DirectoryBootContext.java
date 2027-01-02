package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.bootstrap.LabApplication;
import java.nio.file.Path;
import java.util.Map;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

/** Test harness only. Not included in the OA Maven artifact or discovered by the application. */
final class DirectoryBootContext implements AutoCloseable {
    private final ConfigurableApplicationContext context;

    DirectoryBootContext(Path scratch, Pm01Authentication authentication, DirectoryOrgReadRuntime directory) {
        this(scratch, authentication, directory, Map.of());
    }

    DirectoryBootContext(Path scratch, Pm01Authentication authentication, DirectoryOrgReadRuntime directory,
                         Map<String, Object> identitySettings) {
        Path keystore = scratch.resolve("server.p12");
        if (!keystore.toFile().isFile() || System.getenv("PM04_FIXTURE_KEYSTORE") == null) {
            throw new IllegalStateException("Missing disposable TLS inputs");
        }
        context = new SpringApplicationBuilder(LabApplication.class)
                .initializers(app -> {
                    var beans = app.getBeanFactory();
                    if (identitySettings.isEmpty()) beans.registerSingleton("fixtureAuthentication", authentication);
                    else app.getEnvironment().getPropertySources().addFirst(new org.springframework.core.env.MapPropertySource(
                            "pm01DisposableFixture", Map.copyOf(identitySettings)));
                    beans.registerSingleton("fixtureDirectoryRuntime", directory);
                    app.getEnvironment().getPropertySources().addFirst(new org.springframework.core.env.MapPropertySource(
                            "pm04DisposableFixture", Map.ofEntries(
                                    Map.entry("server.address", "127.0.0.1"), Map.entry("server.port", "0"),
                                    Map.entry("server.ssl.enabled", "true"), Map.entry("server.ssl.key-store", keystore.toUri().toString()),
                                    Map.entry("server.ssl.key-store-type", "PKCS12"),
                                    Map.entry("server.ssl.key-store-password", System.getenv("PM04_FIXTURE_KEYSTORE")),
                                    Map.entry("oa.directory.org-read.enabled", "true"), Map.entry("oa.pm01.enabled", !identitySettings.isEmpty()),
                                    Map.entry("oa.pm01.web.enabled", "false"), Map.entry("oa.pm07.grant-decision.enabled", "false"),
                                    Map.entry("oa.pm55.audit-read.enabled", "false"))));
                }).run();
    }

    int port() {
        return ((WebServerApplicationContext) context).getWebServer().getPort();
    }

    @Override public void close() { context.close(); }
}
