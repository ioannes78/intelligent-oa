package internal.intelligentoa.organization;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.OrganizationCommands.*;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/** Uses the tested domain rules, not caller-supplied rows. All observations are taken under Store.lock. */
public final class OrganizationMutationPlans {
    private final Facts facts;
    private final Writes writes;
    private final Supplier<UUID> newId;

    public OrganizationMutationPlans(Facts facts, Writes writes) { this(facts, writes, UUID::randomUUID); }
    OrganizationMutationPlans(Facts facts, Writes writes, Supplier<UUID> newId) {
        this.facts = Objects.requireNonNull(facts);
        this.writes = Objects.requireNonNull(writes);
        this.newId = Objects.requireNonNull(newId);
    }

    public Mutation prepare(Connection c, Actor actor, Command command) throws SQLException, Precondition {
        try {
            return switch (command) {
                case CreateOrg m -> {
                    var row = facts.tree(c, actor).create(m.kind(), newId.get(), m.company(), m.parent(), m.code(), m.name());
                    yield same(c, write -> { writes.insertOrg(write, actor, row); return new Effect(row.id(), row.version()); });
                }
                case UpdateOrg m -> {
                    var row = facts.tree(c, actor).update(m.kind(), m.target(), m.version(), m.parent(), m.code(), m.name());
                    yield same(c, write -> { writes.updateOrg(write, actor, row, m.version()); return new Effect(row.id(), row.version()); });
                }
                case DeactivateOrg m -> {
                    var row = facts.tree(c, actor).deactivate(m.kind(), m.target(), m.version(), facts.deactivation(c, actor));
                    yield same(c, write -> { writes.updateOrg(write, actor, row, m.version()); return new Effect(row.id(), row.version()); });
                }
                case CreatePerson m -> {
                    var row = PersonRegistration.plan(actor.tenant(), newId.get(), m.number(), m.name(), facts.directory(c, actor));
                    yield same(c, write -> { writes.insertPerson(write, actor, row); return new Effect(row.id(), row.version()); });
                }
                case UpdateAccount m -> {
                    var change = AccountLifecycle.change(actor.tenant(), m.target(), m.version(), m.state(),
                            facts.account(c, actor, m.target()), facts.accountPreconditions(c, actor));
                    yield same(c, write -> { writes.updateAccount(write, actor, change); return new Effect(change.after().id(), change.after().version()); });
                }
                case CreateAppointment m -> {
                    var context = new AppointmentLifecycle.Context(actor.tenant(), facts.asOf(c));
                    var row = AppointmentLifecycle.create(context, newId.get(), m.request(), facts.ownership(c, actor, m.request()),
                            facts.appointments(c, actor, m.request().personId()));
                    yield same(c, write -> { writes.insertAppointment(write, actor, row); return new Effect(row.id(), row.version()); });
                }
                case EndAppointment m -> {
                    var context = new AppointmentLifecycle.Context(actor.tenant(), facts.asOf(c));
                    var request = new AppointmentLifecycle.EndRequest(m.target(), m.version(), m.endAt());
                    var change = AppointmentLifecycle.end(context, facts.tenant(c, actor), request,
                            facts.appointment(c, actor, m.target()), facts.handoff(c, actor));
                    yield same(c, write -> { writes.endAppointment(write, actor, change); return new Effect(change.after().id(), change.after().version()); });
                }
            };
        } catch (JdbcOrganizationFacts.ReadFailure unavailable) {
            throw unavailable.sqlException();
        } catch (Failure rejected) {
            throw new Precondition(rejected.code());
        }
    }

    private static Mutation same(Connection plannedOn, Mutation mutation) {
        return write -> {
            if (write != plannedOn) throw new SQLException("Organization mutation must use the planning connection");
            return mutation.apply(write);
        };
    }

    /** Locked authoritative observations; anything unknown or unavailable must reject, never be synthesized. */
    public interface Facts {
        OrganizationTree tree(Connection c, Actor actor) throws SQLException;
        OrganizationTree.DeactivationGuard deactivation(Connection c, Actor actor) throws SQLException;
        PersonRegistration.Directory directory(Connection c, Actor actor) throws SQLException;
        AccountLifecycle.Account account(Connection c, Actor actor, UUID id) throws SQLException;
        AccountLifecycle.Preconditions accountPreconditions(Connection c, Actor actor) throws SQLException;
        java.time.Instant asOf(Connection c) throws SQLException;
        AppointmentLifecycle.Tenant tenant(Connection c, Actor actor) throws SQLException;
        AppointmentLifecycle.Ownership ownership(Connection c, Actor actor, AppointmentLifecycle.CreateRequest refs) throws SQLException;
        AppointmentLifecycle.PersonAppointments appointments(Connection c, Actor actor, UUID person) throws SQLException;
        AppointmentLifecycle.Appointment appointment(Connection c, Actor actor, UUID id) throws SQLException;
        AppointmentLifecycle.HandoffVerifier handoff(Connection c, Actor actor) throws SQLException;
    }
    /** Must check expected versions, exact affected rows, ownership and required epoch increments atomically. */
    public interface Writes {
        void insertOrg(Connection c, Actor actor, OrganizationTree.Node row) throws SQLException;
        void updateOrg(Connection c, Actor actor, OrganizationTree.Node row, long expectedVersion) throws SQLException;
        void insertPerson(Connection c, Actor actor, PersonRegistration.Person row) throws SQLException;
        void updateAccount(Connection c, Actor actor, AccountLifecycle.Transition change) throws SQLException;
        void insertAppointment(Connection c, Actor actor, AppointmentLifecycle.Appointment row) throws SQLException;
        void endAppointment(Connection c, Actor actor, AppointmentLifecycle.EndChange change) throws SQLException;
    }
}
