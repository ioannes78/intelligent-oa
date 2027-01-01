package internal.intelligentoa.organization;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;

final class DirectoryJdbcPilot {
    private static final UUID TENANT = UUID.fromString("11111111-0000-4000-8000-000000000001");
    private static final UUID OTHER = UUID.fromString("22222222-0000-4000-8000-000000000002");
    private static final UUID SESSION = UUID.fromString("bd2bfd2d-bc95-4a81-8e66-e930d48043b9");
    private static final String ISSUER = "https://fixture.invalid/realms/syn-one";
    private static final String OTHER_ISSUER = "https://fixture.invalid/realms/syn-two";
    private static final String PILOT_APPOINTMENT = "11111111-0000-4000-8000-000000000060";
    private static final String SISTER_APPOINTMENT = "11111111-0000-4000-8000-000000000061";

    private static OrganizationDirectory.Evidence authority(Connection c, OrganizationDirectory.Target target)
            throws SQLException {
        if (target.slice().action() != OrganizationDirectory.Action.ORGS
                || !target.fields().equals(Set.of("kind","id","name"))) return null;
        try (var q = c.prepareStatement("""
                SELECT role_version, rule_version, revision, valid_from, valid_to, explicitly_denied
                FROM pm04_fixture.approval
                WHERE tenant_id = iam.current_tenant() AND tenant_id = ? AND company_id = ?
                  AND appointment_id = ? AND action = 'org.read' AND granted
                """)) {
            q.setObject(1,target.slice().tenant());
            q.setObject(2,target.slice().company());
            q.setObject(3,target.actor().appointment());
            try (var r=q.executeQuery()) {
                if (!r.next()) return null;
                var evidence = new OrganizationDirectory.Evidence(target, OrganizationDirectory.Scope.SAME_COMPANY_S2,
                        r.getBoolean("explicitly_denied") ? OrganizationDirectory.Coverage.EXPLICIT_DENY
                                : OrganizationDirectory.Coverage.VERIFIED_WHOLE_SLICE,
                        "R04", new OrganizationDirectory.Version(r.getObject("role_version",UUID.class), 1),
                        new OrganizationDirectory.Version(r.getObject("rule_version",UUID.class), 1),
                        r.getLong("revision"), r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_to",OffsetDateTime.class).toInstant());
                if (r.next()) throw new SQLException("Ambiguous synthetic authority");
                return evidence;
            }
        }
    }

    private static PGSimpleDataSource dataSource(String ca) {
        var source=new PGSimpleDataSource();
        source.setServerNames(new String[]{"127.0.0.1"});
        source.setPortNumbers(new int[]{35435});
        source.setDatabaseName("oa_stage03a_directory_fixture");
        source.setUser("oa_directory_owner");
        source.setPassword(System.getenv("STAGE03A_PILOT_PASSWORD"));
        source.setSslMode("verify-full");
        source.setSslRootCert(ca);
        return source;
    }

    private static void fixtureWrite(PGSimpleDataSource source,String sql) throws SQLException {
        try (var c=source.getConnection()) {
            c.setAutoCommit(false);
            try (var statement=c.createStatement()) {
                statement.execute("SELECT set_config('oa.tenant_id','" + TENANT + "',true)");
                statement.execute("SELECT tenant_id FROM iam.org_write_guard WHERE tenant_id=iam.current_tenant() FOR UPDATE NOWAIT");
                if (statement.executeUpdate(sql) != 1) throw new SQLException("Fixture must modify one row");
            }
            c.commit();
        }
    }

    private static void require(boolean condition,String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void denied(DirectoryReadPort directory, AuthenticatedSession human,String cursor,
                               ErrorCode expected,String label) throws SQLException {
        try {
            directory.readOrganizations(human,1,cursor);
        } catch (Failure e) {
            require(e.code()==expected,label + " unexpected result " + e.code());
            System.out.println("PASS " + label + " " + e.code());
            return;
        }
        throw new AssertionError(label + " returned a page");
    }

    private static String first(DirectoryReadPort directory,AuthenticatedSession human) throws SQLException {
        var page=directory.readOrganizations(human,1,null);
        require(page.items().size()==1 && page.nextCursor()!=null
                && page.items().getFirst().kind()==DirectoryReadPort.Kind.COMPANY
                && page.items().getFirst().name().equals("Synthetic company A"),"first page");
        return page.nextCursor();
    }

    public static void main(String[] args) throws Exception {
        var source=dataSource(args[0]);
        var sessions=new JdbcDirectorySessions(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(
                ISSUER,TENANT,OTHER_ISSUER,OTHER))));
        var transactions=new TenantTransactions(source,c -> {
            try (var q=c.createStatement(); var row=q.executeQuery("""
                    SELECT session_user=current_user AND current_user='oa_directory_owner'
                           AND current_database()='oa_stage03a_directory_fixture'
                           AND NOT rolsuper AND NOT rolbypassrls
                    FROM pg_roles WHERE rolname=current_user
                    """)) {
                require(row.next() && row.getBoolean(1),"expected disposable migration-owner only");
            }
        });
        var directory=new OrganizationDirectory(transactions,sessions,DirectoryJdbcPilot::authority,
                new JdbcOrganizationDirectory(),new DirectoryCursors(16,Duration.ofMinutes(2),System::nanoTime));
        var human=new AuthenticatedSession(new VerifiedHuman(ISSUER,"synthetic-one"),SESSION);
        var other=new AuthenticatedSession(new VerifiedHuman(OTHER_ISSUER,"synthetic-two"),SESSION);

        var key=first(directory,human);
        var next=directory.readOrganizations(human,1,key);
        require(next.items().size()==1 && next.nextCursor()==null
                && next.items().getFirst().kind()==DirectoryReadPort.Kind.DEPARTMENT
                && next.items().getFirst().name().equals("Synthetic department A"),"filtered continuation");
        System.out.println("PASS same company pages and exclusion of sister company rows");
        denied(directory,other,key,ErrorCode.ACCESS_DENIED,"other tenant cannot use pilot cursor");

        fixtureWrite(source,"UPDATE iam.context_session SET appointment_id='"+SISTER_APPOINTMENT+
                "',row_version=row_version+1 WHERE id='"+SESSION+"'");
        denied(directory,human,key,ErrorCode.ACCESS_DENIED,"changed appointment to sister company");
        fixtureWrite(source,"UPDATE iam.context_session SET appointment_id='"+PILOT_APPOINTMENT+
                "',row_version=row_version+1 WHERE id='"+SESSION+"'");
        denied(directory,human,key,ErrorCode.INVALID_REQUEST,"original cursor after returning to original appointment");

        key=first(directory,human);
        fixtureWrite(source,"UPDATE pm04_fixture.approval SET valid_to=statement_timestamp(),revision=revision+1");
        denied(directory,human,key,ErrorCode.ACCESS_DENIED,"expired grant");

        fixtureWrite(source,"UPDATE pm04_fixture.approval SET valid_to=now()+interval '10 minutes',revision=revision+1");
        key=first(directory,human);
        fixtureWrite(source,"UPDATE pm04_fixture.approval SET granted=false,revision=revision+1");
        denied(directory,human,key,ErrorCode.ACCESS_DENIED,"revoked grant");

        fixtureWrite(source,"UPDATE pm04_fixture.approval SET granted=true,revision=revision+1");
        key=first(directory,human);
        fixtureWrite(source,"UPDATE pm04_fixture.approval SET explicitly_denied=true,revision=revision+1");
        denied(directory,human,key,ErrorCode.ACCESS_DENIED,"explicit deny overrides present grant");
    }
}
