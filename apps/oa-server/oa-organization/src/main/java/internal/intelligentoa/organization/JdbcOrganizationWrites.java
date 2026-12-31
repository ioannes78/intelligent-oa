package internal.intelligentoa.organization;

import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

/** Bounded SQL for validated plans only. No datasource is registered and no runtime rights are added.
 * A later transaction adapter must hold the tenant/authority lock and provide all facts before calling.
 */
public final class JdbcOrganizationWrites implements OrganizationMutationPlans.Writes {
    @Override public void insertOrg(Connection c, Actor actor, OrganizationTree.Node n) throws SQLException {
        owned(actor, n.tenant());
        if (n.kind() == OrganizationTree.Kind.COMPANY) {
            execute(c, """
                insert into iam.company (tenant_id,id,parent_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
                values (?,?,?,?,?,? ,?,'HUMAN',?,'HUMAN')
                """, n.tenant(), n.id(), n.parent(), n.code(), n.name(), n.state().name(), actor.account(), actor.account());
        } else {
            execute(c, """
                insert into iam.department (tenant_id,id,company_id,parent_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
                values (?,?,?,?,?,?,? ,?,'HUMAN',?,'HUMAN')
                """, n.tenant(), n.id(), n.company(), n.parent(), n.code(), n.name(), n.state().name(), actor.account(), actor.account());
        }
    }

    @Override public void updateOrg(Connection c, Actor actor, OrganizationTree.Node n, long expectedVersion) throws SQLException {
        owned(actor, n.tenant());
        if (n.version() != expectedVersion + 1) throw new SQLException("Invalid organization version change");
        if (n.kind() == OrganizationTree.Kind.COMPANY) {
            execute(c, """
                update iam.company set parent_id=?,code=?,name=?,state=?,row_version=?,
                  updated_at=pg_catalog.clock_timestamp(),updated_by=?,updated_actor_type='HUMAN'
                where tenant_id=? and id=? and row_version=? and state='ACTIVE'
                """, n.parent(), n.code(), n.name(), n.state().name(), n.version(), actor.account(), n.tenant(), n.id(), expectedVersion);
        } else {
            execute(c, """
                update iam.department set parent_id=?,code=?,name=?,state=?,row_version=?,
                  updated_at=pg_catalog.clock_timestamp(),updated_by=?,updated_actor_type='HUMAN'
                where tenant_id=? and company_id=? and id=? and row_version=? and state='ACTIVE'
                """, n.parent(), n.code(), n.name(), n.state().name(), n.version(), actor.account(), n.tenant(), n.company(), n.id(), expectedVersion);
        }
        bumpTenant(c, actor);
    }

    @Override public void insertPerson(Connection c, Actor actor, PersonRegistration.Person row) throws SQLException {
        owned(actor, row.tenant());
        execute(c, """
            insert into iam.person (tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
            values (?,?,?,?,'ACTIVE',?,'HUMAN',?,'HUMAN')
            """, row.tenant(), row.id(), row.number(), row.name(), actor.account(), actor.account());
    }

    @Override public void updateAccount(Connection c, Actor actor, AccountLifecycle.Transition change) throws SQLException {
        var before = change.before(); var after = change.after();
        owned(actor, before.tenant()); owned(actor, after.tenant());
        if (!before.id().equals(after.id()) || !before.person().equals(after.person()) || after.state() == before.state()
                || after.authorizationEpoch() != before.authorizationEpoch() + 1 || after.version() != before.version() + 1) {
            throw new SQLException("Invalid account state change");
        }
        execute(c, """
            update iam.account set state=?,authz_epoch=?,row_version=?,updated_at=pg_catalog.clock_timestamp(),updated_by=?,updated_actor_type='HUMAN'
            where tenant_id=? and id=? and person_id=? and state=? and authz_epoch=? and row_version=?
            """, after.state().name(), after.authorizationEpoch(), after.version(), actor.account(), before.tenant(),
                before.id(), before.person(), before.state().name(), before.authorizationEpoch(), before.version());
    }

    @Override public void insertAppointment(Connection c, Actor actor, AppointmentLifecycle.Appointment row) throws SQLException {
        owned(actor, row.tenantId());
        if (row.state() != AppointmentLifecycle.AppointmentState.ACTIVE) throw new SQLException("Invalid new appointment state");
        execute(c, """
            insert into iam.appointment (tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,valid_to,
                state,created_by,created_actor_type,updated_by,updated_actor_type)
            values (?,?,?,?,?,?,?,?,?,'ACTIVE',?,'HUMAN',?,'HUMAN')
            """, row.tenantId(), row.id(), row.personId(), row.companyId(), row.departmentId(), row.positionId(), row.primary(),
                row.validFrom(), row.validTo(), actor.account(), actor.account());
        bumpTenant(c, actor);
    }

    @Override public void endAppointment(Connection c, Actor actor, AppointmentLifecycle.EndChange change) throws SQLException {
        var before = change.before(); var after = change.after();
        owned(actor, before.tenantId()); owned(actor, after.tenantId());
        if (!before.id().equals(after.id()) || after.state() != AppointmentLifecycle.AppointmentState.ENDED
                || after.version() != before.version() + 1 || after.validTo() == null) throw new SQLException("Invalid appointment closure");
        execute(c, """
            update iam.appointment set state='ENDED',valid_to=?,row_version=?,updated_at=pg_catalog.clock_timestamp(),updated_by=?,updated_actor_type='HUMAN'
            where tenant_id=? and id=? and row_version=? and state='ACTIVE'
            """, after.validTo(), after.version(), actor.account(), before.tenantId(), before.id(), before.version());
        bumpTenant(c, actor);
    }

    private static void bumpTenant(Connection c, Actor actor) throws SQLException {
        execute(c, """
            update iam.tenant set authz_epoch=authz_epoch+1
            where id=? and authz_epoch=? and authz_epoch < 9223372036854775807
            """, actor.tenant(), actor.tenantEpoch());
    }

    private static void owned(Actor actor, UUID tenant) throws SQLException {
        if (!actor.tenant().equals(tenant)) throw new SQLException("Mismatched mutation tenant");
    }

    private static void execute(Connection c, String sql, Object... args) throws SQLException {
        try (PreparedStatement statement = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; ++i) {
                Object arg = args[i];
                statement.setObject(i + 1, arg instanceof Instant time ? time.atOffset(ZoneOffset.UTC) : arg);
            }
            if (statement.executeUpdate() != 1) throw new SQLException("Organization mutation must affect one row");
        }
    }
}
