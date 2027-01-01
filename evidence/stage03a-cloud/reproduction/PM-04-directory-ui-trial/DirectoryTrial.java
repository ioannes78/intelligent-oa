package internal.intelligentoa.trial;

import internal.intelligentoa.bootstrap.LabApplication;
import internal.intelligentoa.bootstrap.pm01.DirectoryOrgReadRuntime;
import internal.intelligentoa.organization.FixedDirectoryPilot;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.boot.SpringApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
public class DirectoryTrial {
    public static void main(String[] args) {
        SpringApplication.run(new Class<?>[]{LabApplication.class, DirectoryTrial.class}, args);
    }

    @Bean
    DirectoryOrgReadRuntime trialDirectoryRuntime() {
        return () -> {
            var source = new PGSimpleDataSource();
            source.setServerNames(new String[]{"127.0.0.1"});
            source.setPortNumbers(new int[]{35432});
            source.setDatabaseName("oa_pm04_fixed_pilot");
            source.setUser("pm04_reader");
            source.setPassword(System.getenv("PM04_TRIAL_READER_PASSWORD"));
            source.setSslMode("verify-full");
            source.setSslRootCert(System.getenv("PM04_TRIAL_CA"));
            try (var connection = source.getConnection()) {
                FixedDirectoryPilot.verifyReader(connection);
            } catch (java.sql.SQLException e) {
                throw new IllegalStateException("Test directory role could not be verified", e);
            }
            return new FixedDirectoryPilot(source)::readOrganizations;
        };
    }
}
