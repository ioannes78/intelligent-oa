package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommands.*;
import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganizationMutationPlansTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 0, 0, id(99));
    private static final UUID GENERATED = id(10);
    private final Connection transaction = fake(Connection.class, (p, m, a) -> { throw new AssertionError(m.getName()); });

    @Test
    void personPlanUsesTrustedTenantAndGeneratedIdAndWritesOnlyDuringApply() throws Exception {
        var inserted = new ArrayList<PersonRegistration.Person>();
        var plans = plans((tenant, id, code) -> {
            assertEquals(ACTOR.tenant(), tenant);
            assertEquals(GENERATED, id);
            return new PersonRegistration.Availability(tenant, true, false, false);
        }, inserted);
        var mutation = plans.prepare(transaction, ACTOR, new CreatePerson("SYN-1", "Synthetic"));
        assertTrue(inserted.isEmpty());
        assertThrows(SQLException.class, () -> mutation.apply(fake(Connection.class, (p, m, a) -> null)));
        assertEquals(new Effect(GENERATED, 0), mutation.apply(transaction));
        assertEquals(List.of(new PersonRegistration.Person(ACTOR.tenant(), GENERATED, "SYN-1", "Synthetic", 0)), inserted);
    }

    @Test
    void duplicateOrMissingTenantFactsNeverYieldAMutation() {
        var inserted = new ArrayList<PersonRegistration.Person>();
        for (PersonRegistration.Availability fact : new PersonRegistration.Availability[]{
                null, new PersonRegistration.Availability(ACTOR.tenant(), true, false, true)}) {
            var plans = plans((t, id, code) -> fact, inserted);
            assertThrows(Precondition.class,
                    () -> plans.prepare(transaction, ACTOR, new CreatePerson("SYN-1", "Synthetic")));
        }
        assertTrue(inserted.isEmpty());
    }

    private OrganizationMutationPlans plans(PersonRegistration.Directory directory, List<PersonRegistration.Person> inserted) {
        var facts = fake(OrganizationMutationPlans.Facts.class, (p, m, a) -> {
            if (!m.getName().equals("directory")) throw new AssertionError(m.getName());
            assertSame(transaction, a[0]); assertSame(ACTOR, a[1]);
            return directory;
        });
        var writes = fake(OrganizationMutationPlans.Writes.class, (p, m, a) -> {
            if (!m.getName().equals("insertPerson")) throw new AssertionError(m.getName());
            assertSame(transaction, a[0]); assertSame(ACTOR, a[1]);
            inserted.add((PersonRegistration.Person) a[2]);
            return null;
        });
        return new OrganizationMutationPlans(facts, writes, () -> GENERATED);
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
