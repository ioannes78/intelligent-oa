package internal.intelligentoa.bootstrap.pm01;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import internal.intelligentoa.audit.IdentityAudit;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityContextService.SelfServicePolicy;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.JdbcPm01Authority;
import java.net.URI;
import java.time.Clock;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/** Explicit, fail-closed registration. No fallback identity, permission grant or database. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "oa.pm01.enabled", havingValue = "true")
class Pm01Configuration {
    @Bean
    Settings pm01Settings(Environment env) {
        try {
            boolean lab = Boolean.TRUE.equals(env.getProperty("oa.pm01.loopback-lab", Boolean.class));
            if (lab && !"127.0.0.1".equals(env.getProperty("server.address"))) throw invalid();
            URI issuer = URI.create(required(env, "issuer"));
            if (issuer.getHost() == null || issuer.getRawUserInfo() != null || issuer.getRawQuery() != null
                    || issuer.getRawFragment() != null || issuer.getPort() == 0 || issuer.getPort() > 65535
                    || !issuer.getRawPath().matches("/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
                    || !("https".equals(issuer.getScheme()) || lab && "http".equals(issuer.getScheme()))
                    || issuer.toString().length() > 255 || lab && !"127.0.0.1".equals(issuer.getHost())) throw invalid();
            String confidential = opaque(env, "introspection-client-id");
            String human = opaque(env, "human-client-id");
            if (human.equals(confidential)) throw invalid();
            String audience = opaque(env, "audience");
            if (audience.equals(human) || audience.equals(confidential)) throw invalid();
            String keyId = env.getProperty("oa.pm01.signature.key-id");
            String spki = env.getProperty("oa.pm01.signature.public-key-spki");
            // Only the explicitly isolated loopback lab may retain the legacy introspection-only mode.
            if ((keyId == null) != (spki == null) || keyId == null && !lab) throw invalid();
            var verifier = keyId == null ? Optional.<Pm01SignedAccessToken>empty()
                    : Optional.of(Pm01SignedAccessToken.fromSpki(spki, keyId));
            String dbHost = required(env, "db.host");
            String dbName = required(env, "db.name");
            int dbPort = Integer.parseInt(required(env, "db.port"));
            if (!dbHost.matches("[A-Za-z0-9][A-Za-z0-9.-]{0,252}") || lab && !"127.0.0.1".equals(dbHost)
                    || !dbName.matches("[A-Za-z0-9_]{1,63}") || dbPort < 1 || dbPort > 65535) throw invalid();
            return new Settings(issuer, audience, human, confidential, required(env, "introspection-client-secret"),
                    ApiProtocol.parseUuid(required(env, "tenant-id")), dbHost, dbPort, dbName,
                    required(env, "db.password"), lab, verifier);
        } catch (RuntimeException ignored) {
            // Do not surface underlying bind exception values or credentials in startup errors.
            throw invalid();
        }
    }

    @Bean
    Pm01Authentication pm01Authentication(Settings s) {
        return new Pm01Authentication(new FixedIssuerIntrospector(s.issuer, s.confidential, s.secret),
                s.issuer.toString(), s.audience, s.human, s.verifier, Clock.systemUTC());
    }

    @Bean(destroyMethod = "close")
    HikariDataSource pm01Pool(Settings s) {
        PGSimpleDataSource pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{s.dbHost});
        pg.setPortNumbers(new int[]{s.dbPort});
        pg.setDatabaseName(s.dbName);
        pg.setUser("oa_runtime");
        pg.setPassword(s.dbPassword);
        pg.setSslMode(s.lab ? "disable" : "verify-full");
        pg.setConnectTimeout(3);
        pg.setSocketTimeout(8);
        return new HikariDataSource(poolConfig(pg, "oa-pm01", 8));
    }

    static HikariConfig poolConfig(PGSimpleDataSource pg, String name, int capacity) {
        HikariConfig pool = new HikariConfig();
        pool.setPoolName(name);
        pool.setDataSource(pg);
        pool.setMaximumPoolSize(capacity);
        pool.setMinimumIdle(0);
        pool.setInitializationFailTimeout(-1);
        pool.setConnectionTimeout(3500);
        pool.setAutoCommit(true);
        pool.setTransactionIsolation("TRANSACTION_READ_COMMITTED");
        return pool;
    }

    @Bean
    SelfServicePolicy pm01Authority() {
        return new JdbcPm01Authority();
    }

    @Bean
    Pm01Controller.Operations pm01Operations(@Qualifier("pm01Pool") HikariDataSource pool, Settings settings,
                                              @Qualifier("pm01Authority") SelfServicePolicy authority) {
        var context = new IdentityContextService(new TenantTransactions(pool, runtimeRole()),
                new IdentityDirectory(Map.of(settings.issuer.toString(), settings.tenant)), new IdentityAudit(), authority);
        return new Pm01Controller.Operations() {
            @Override
            public IdentityContextService.ProfileView profile(AuthenticatedSession session, RequestIds ids) {
                return context.profile(session, ids);
            }
            @Override
            public IdentityContextService.ContextView select(AuthenticatedSession session, UUID appointment, long expected,
                                                              String key, RequestIds ids) {
                return context.select(session, appointment, expected, key, ids);
            }
        };
    }

    /** Also used by the opt-in pool fixture. This check grants no data authority. */
    static TenantTransactions.ConnectionCheck runtimeRole() {
        return tx -> {
            try (var statement = tx.prepareStatement("""
                    SELECT EXISTS (SELECT FROM pg_catalog.pg_roles AS r
                        WHERE r.rolname = 'oa_runtime' AND current_user = r.rolname AND session_user = r.rolname
                        AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
                        AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS elevated
                            WHERE (elevated.rolsuper OR elevated.rolbypassrls OR elevated.rolcreaterole
                                OR elevated.rolcreatedb OR elevated.rolreplication)
                            AND pg_catalog.pg_has_role(r.oid, elevated.oid, 'MEMBER'))
                        AND NOT EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                            WHERE n.nspname IN ('iam', 'ops') AND c.relkind IN ('r', 'p')
                            AND pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER')))
                    """); var row = statement.executeQuery()) {
                if (!row.next() || !row.getBoolean(1) || row.wasNull() || row.next()) {
                    throw new ApiProtocol.Failure(ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE);
                }
            }
        };
    }

    private static String required(Environment env, String suffix) {
        String value = env.getProperty("oa.pm01." + suffix);
        if (value == null || value.isBlank() || value.length() > 1024 || value.codePoints().anyMatch(Character::isISOControl)) {
            throw invalid();
        }
        return value;
    }

    private static String opaque(Environment env, String suffix) {
        String value = required(env, suffix);
        if (!value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) throw invalid();
        return value;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid or incomplete PM-01 configuration");
    }

    record Settings(URI issuer, String audience, String human, String confidential, String secret, UUID tenant,
                    String dbHost, int dbPort, String dbName, String dbPassword, boolean lab,
                    Optional<Pm01SignedAccessToken> verifier) {
        @Override public String toString() { return "PM-01 settings (redacted)"; }
    }
}
