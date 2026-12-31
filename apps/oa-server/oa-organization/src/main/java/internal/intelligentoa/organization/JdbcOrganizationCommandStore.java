package internal.intelligentoa.organization;

import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.organization.OrganizationCommands.*;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;

/** Unregistered store for the V005/V006 transaction design. Never bind to the existing oa_runtime pool. */
public final class JdbcOrganizationCommandStore implements Store {
    private final OrganizationMutationPlans plans;
    private final JdbcOrganizationReceipts receipts = new JdbcOrganizationReceipts();

    public JdbcOrganizationCommandStore(OrganizationMutationPlans.Facts facts) {
        this(new OrganizationMutationPlans(facts, new JdbcOrganizationWrites()));
    }

    JdbcOrganizationCommandStore(OrganizationMutationPlans plans) { this.plans = Objects.requireNonNull(plans); }

    @Override public void lock(Connection c, java.util.UUID tenant) throws SQLException {
        // Before selected-session or business-row locks. Every authority writer affecting this
        // snapshot must use the same fence, including person, account and position lifecycle writers.
        OrganizationPolicyFence.write(c, tenant);
    }

    @Override public Receipt readReceipt(Connection c, ReceiptKey key) throws SQLException {
        return receipts.read(c, key);
    }

    @Override public Mutation prepare(Connection c, Actor actor, Command command) throws SQLException, Precondition {
        return plans.prepare(c, actor, command);
    }

    @Override public void saveReceipt(Connection c, ReceiptKey key, Receipt receipt) throws SQLException {
        receipts.append(c, key, receipt);
    }
}
