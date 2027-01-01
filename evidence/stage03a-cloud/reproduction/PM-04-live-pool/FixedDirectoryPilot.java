package internal.intelligentoa.organization;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;

/** Test-only adapter. Never registered with OA. */
public final class FixedDirectoryPilot implements DirectoryReadPort {
    private static final UUID TENANT = UUID.fromString("11111111-0000-4000-8000-000000000001");
    private static final UUID SESSION = UUID.fromString("bd2bfd2d-bc95-4a81-8e66-e930d48043b9");
    private static final String ISSUER = "https://fixture.invalid/realms/syn-one";
    private static final String OTHER_ISSUER = "https://fixture.invalid/realms/syn-two";
    private static final String APPOINTMENT = "11111111-0000-4000-8000-000000000060";
    private static final String SISTER = "11111111-0000-4000-8000-000000000061";
    private final TenantTransactions transaction;

    public FixedDirectoryPilot(javax.sql.DataSource source) {
        transaction = new TenantTransactions(source, FixedDirectoryPilot::verifyReader);
    }

    public static void verifyReader(Connection c) throws SQLException {
        try (var q=c.createStatement(); var r=q.executeQuery("""
            SELECT session_user=current_user AND session_user='pm04_reader'
                AND current_database()='oa_pm04_fixed_pilot'
                AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit)
                AND NOT pg_has_role('pm04_executor','MEMBER') AND NOT pg_has_role('oa_directory_owner','MEMBER')
                AND EXISTS (SELECT FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)
            FROM pg_roles WHERE rolname=session_user
            """)) {
            if (!r.next() || !r.getBoolean(1)) throw new SQLException("Expected independent fixture TLS reader");
        }
    }

    @Override public Page readOrganizations(AuthenticatedSession human,int requested,String cursor) throws SQLException {
        if (human==null || human.human()==null || human.key()==null) throw new Failure(ErrorCode.CONTEXT_INVALID);
        int pageSize=ApiProtocol.pageSize(requested);
        try {
            return transaction.run(TENANT,c->{
                try (var q=c.prepareStatement("SELECT * FROM pm04_fixture.read_orgs(?,?,?,?,?)")) {
                    q.setString(1,human.human().issuer());
                    q.setString(2,human.human().subject());
                    q.setObject(3,human.key());
                    q.setInt(4,pageSize);
                    q.setString(5,cursor);
                    try (var r=q.executeQuery()) {
                        List<Entry> entries=new ArrayList<>();
                        String next=null;
                        while(r.next()) {
                            if (entries.size()>=pageSize || next!=null) throw new SQLException("Invalid fixture page");
                            var kind=Kind.valueOf(r.getString("kind"));
                            UUID id=r.getObject("id",UUID.class);
                            String name=r.getString("name");
                            if (kind==Kind.PERSON || id==null || name==null || name.isBlank())
                                throw new SQLException("Invalid fixture projection");
                            entries.add(new Entry(kind,id,name));
                            next=r.getString("next_cursor");
                            if (next!=null && (entries.size()!=pageSize || !next.matches("[0-9a-f]{32}")))
                                throw new SQLException("Invalid fixture continuation");
                        }
                        return new Page(entries,next);
                    }
                }
            });
        } catch (SQLException e) {
            if ("42501".equals(e.getSQLState())) throw new Failure(ErrorCode.ACCESS_DENIED);
            if ("22023".equals(e.getSQLState())) throw new Failure(ErrorCode.INVALID_REQUEST);
            throw e;
        }
    }

    @Override public Page readPeople(AuthenticatedSession human,int requested,String cursor) {
        throw new Failure(ErrorCode.ACCESS_DENIED);
    }

    public static PGSimpleDataSource connection(String role,String ca,String password) {
        var source=new PGSimpleDataSource();
        source.setServerNames(new String[]{"127.0.0.1"});
        source.setPortNumbers(new int[]{35436});
        source.setDatabaseName("oa_pm04_fixed_pilot");
        source.setUser(role);
        source.setPassword(password);
        source.setSslMode("verify-full");
        source.setSslRootCert(ca);
        return source;
    }

    public static void fixtureWrite(PGSimpleDataSource source,String sql) throws SQLException {
        try (var c=source.getConnection()) {
            c.setAutoCommit(false);
            try (var statement=c.createStatement()) {
                statement.execute("SELECT set_config('oa.tenant_id','" + TENANT + "',true)");
                statement.execute("SELECT tenant_id FROM iam.org_write_guard WHERE tenant_id=iam.current_tenant() FOR NO KEY UPDATE NOWAIT");
                if (statement.executeUpdate(sql)!=1) throw new SQLException("Fixture must modify exactly one row");
            }
            c.commit();
        }
    }

    private static void require(boolean condition,String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void denied(DirectoryReadPort directory,AuthenticatedSession human,String cursor,
                               ErrorCode expected,String label) throws SQLException {
        try {
            directory.readOrganizations(human,1,cursor);
        } catch (Failure e) {
            require(e.code()==expected,label+" unexpected result "+e.code());
            System.out.println("PASS "+label+" "+e.code());
            return;
        }
        throw new AssertionError(label+" returned a page");
    }

    private static String first(DirectoryReadPort directory,AuthenticatedSession human) throws SQLException {
        var page=directory.readOrganizations(human,1,null);
        require(page.items().size()==1 && page.nextCursor()!=null
                && page.items().getFirst().kind()==Kind.COMPANY
                && page.items().getFirst().name().equals("Synthetic company A"),"first page");
        return page.nextCursor();
    }

    public static void main(String[] args) throws Exception {
        var reader=connection("pm04_reader",args[0],System.getenv("PM04_FIXTURE_READER"));
        var owner=connection("oa_directory_owner",args[0],System.getenv("PM04_FIXTURE_OWNER"));
        var directory=new FixedDirectoryPilot(reader);
        var human=new AuthenticatedSession(new VerifiedHuman(ISSUER,"synthetic-one"),SESSION);
        var other=new AuthenticatedSession(new VerifiedHuman(OTHER_ISSUER,"synthetic-two"),SESSION);
        try (var c=reader.getConnection()) {
            verifyReader(c);
            System.out.println("PASS independent non-owner reader on verified TLS");
        }

        var cursor=first(directory,human);
        var second=directory.readOrganizations(human,1,cursor);
        require(second.items().size()==1 && second.nextCursor()==null && second.items().getFirst().kind()==Kind.DEPARTMENT
                && second.items().getFirst().name().equals("Synthetic department A"),"second page");
        System.out.println("PASS exact same-company first page and continuation");
        denied(directory,other,cursor,ErrorCode.ACCESS_DENIED,"other issuer cannot continue pilot page");

        fixtureWrite(owner,"UPDATE iam.context_session SET appointment_id='"+SISTER+
                "',row_version=row_version+1 WHERE id='"+SESSION+"'");
        denied(directory,human,cursor,ErrorCode.ACCESS_DENIED,"switch to sister company");
        fixtureWrite(owner,"UPDATE iam.context_session SET appointment_id='"+APPOINTMENT+
                "',row_version=row_version+1 WHERE id='"+SESSION+"'");
        denied(directory,human,cursor,ErrorCode.INVALID_REQUEST,"switch back keeps original cursor invalid");

        cursor=first(directory,human);
        fixtureWrite(owner,"UPDATE pm04_fixture.pilot_grant SET valid_to=clock_timestamp(),revision=revision+1");
        denied(directory,human,cursor,ErrorCode.ACCESS_DENIED,"grant expiry");

        fixtureWrite(owner,"UPDATE pm04_fixture.pilot_grant SET valid_to=now()+interval '10 minutes',revision=revision+1");
        cursor=first(directory,human);
        fixtureWrite(owner,"UPDATE pm04_fixture.pilot_grant SET allowed=false,revision=revision+1");
        denied(directory,human,cursor,ErrorCode.ACCESS_DENIED,"grant revoke");

        fixtureWrite(owner,"UPDATE pm04_fixture.pilot_grant SET allowed=true,revision=revision+1");
        cursor=first(directory,human);
        fixtureWrite(owner,"UPDATE pm04_fixture.pilot_grant SET explicitly_denied=true,revision=revision+1");
        denied(directory,human,cursor,ErrorCode.ACCESS_DENIED,"explicit deny overrides present grant");

        try (var lock=owner.getConnection(); var sql=lock.createStatement()) {
            lock.setAutoCommit(false);
            sql.execute("SELECT set_config('oa.tenant_id','" + TENANT + "',true)");
            sql.execute("SELECT tenant_id FROM iam.org_write_guard WHERE tenant_id=iam.current_tenant() FOR NO KEY UPDATE");
            try {
                directory.readOrganizations(human,1,null);
                throw new AssertionError("directory ignored held write fence");
            } catch (SQLException e) {
                require("55P03".equals(e.getSQLState()),"unexpected lock outcome");
                System.out.println("PASS independent connection write fence fails closed");
            }
            lock.rollback();
        }
    }
}
