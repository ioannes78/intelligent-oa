package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;
import static internal.intelligentoa.organization.OrganizationTree.Kind.COMPANY;
import static internal.intelligentoa.organization.OrganizationTree.Kind.DEPARTMENT;
import static internal.intelligentoa.organization.OrganizationTree.State.ACTIVE;
import static internal.intelligentoa.organization.OrganizationTree.State.DISABLED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.OrganizationTree.Kind;
import internal.intelligentoa.organization.OrganizationTree.Node;
import internal.intelligentoa.organization.OrganizationTree.State;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class OrganizationTreeTest {
    private static final UUID TENANT = id(1), SECOND_TENANT = id(2), ROOT = id(10), CHILD = id(11),
            GRANDCHILD = id(12), OTHER = id(13), DEPT = id(21), SUBDEPT = id(22), FOREIGN_DEPT = id(23);
    private static final List<Node> SNAPSHOT = List.of(
            node(COMPANY, ROOT, null, null, ACTIVE), node(COMPANY, CHILD, null, ROOT, ACTIVE),
            node(COMPANY, GRANDCHILD, null, CHILD, ACTIVE), node(COMPANY, OTHER, null, null, ACTIVE),
            node(DEPARTMENT, DEPT, ROOT, null, ACTIVE), node(DEPARTMENT, SUBDEPT, ROOT, DEPT, ACTIVE),
            node(DEPARTMENT, FOREIGN_DEPT, OTHER, null, ACTIVE));
    private final OrganizationTree tree = new OrganizationTree(TENANT, SNAPSHOT);

    @Test
    void createsRootAndChildWithServerOwnership() {
        var root = tree.create(COMPANY, id(90), null, null, "new-root", "New company");
        var department = tree.create(DEPARTMENT, id(91), ROOT, DEPT, "new-dept", "New department");
        assertEquals(TENANT, root.tenant());
        assertEquals(0, root.version());
        assertNull(root.parent());
        assertEquals(ROOT, department.company());
        assertEquals(DEPT, department.parent());
        assertEquals(ACTIVE, department.state());
    }

    @Test
    void rejectsCompanyAndDepartmentCyclesEvenAcrossSeveralLevels() {
        rejects(POLICY_CONFLICT, () -> tree.update(COMPANY, ROOT, 2, GRANDCHILD, "root", "Root"));
        rejects(POLICY_CONFLICT, () -> tree.update(DEPARTMENT, DEPT, 2, SUBDEPT, "dept", "Department"));
        rejects(POLICY_CONFLICT, () -> tree.update(COMPANY, CHILD, 2, CHILD, "child", "Child"));
    }

    @Test
    void rejectsWrongCompanyMissingDisabledOrMismatchedParents() {
        rejects(POLICY_CONFLICT, () -> tree.update(DEPARTMENT, DEPT, 2, FOREIGN_DEPT, "dept", "Department"));
        rejects(POLICY_CONFLICT, () -> tree.create(COMPANY, id(90), null, id(555), "new", "New"));
        rejects(POLICY_CONFLICT, () -> tree.create(COMPANY, id(90), null, DEPT, "new", "New"));
        var disabled = new OrganizationTree(TENANT, List.of(node(COMPANY, ROOT, null, null, DISABLED)));
        rejects(POLICY_CONFLICT, () -> disabled.create(DEPARTMENT, id(90), ROOT, null, "new", "New"));
    }

    @Test
    void detectsAnAlreadyMalformedAncestorChain() {
        var cyclic = new OrganizationTree(TENANT, List.of(node(COMPANY, ROOT, null, GRANDCHILD, ACTIVE),
                node(COMPANY, GRANDCHILD, null, ROOT, ACTIVE)));
        rejects(POLICY_CONFLICT, () -> cyclic.create(COMPANY, CHILD, null, ROOT, "child", "Child"));
        var broken = new OrganizationTree(TENANT, List.of(node(COMPANY, ROOT, null, CHILD, ACTIVE)));
        rejects(POLICY_CONFLICT, () -> broken.create(DEPARTMENT, DEPT, ROOT, null, "dept", "Dept"));
    }

    @Test
    void tenantAndDuplicateFactsFailClosed() {
        var foreign = new Node(SECOND_TENANT, COMPANY, ROOT, null, null, "code", "Company", ACTIVE, 2);
        rejects(POLICY_CONFLICT, () -> new OrganizationTree(TENANT, List.of(foreign)));
        rejects(POLICY_CONFLICT, () -> new OrganizationTree(TENANT, List.of(SNAPSHOT.getFirst(), SNAPSHOT.getFirst())));
        rejects(POLICY_CONFLICT, () -> new OrganizationTree(TENANT, null));
        var reusedCode = new Node(TENANT, COMPANY, id(90), null, null, ROOT.toString(), "Duplicate", ACTIVE, 2);
        rejects(POLICY_CONFLICT, () -> new OrganizationTree(TENANT, List.of(SNAPSHOT.getFirst(), reusedCode)));
    }

    @Test
    void movesOnlyTheTargetAndRequiresExactVersion() {
        var moved = tree.update(COMPANY, CHILD, 2, OTHER, "changed", "Moved");
        assertEquals(OTHER, moved.parent());
        assertEquals(3, moved.version());
        assertEquals(ROOT, SNAPSHOT.get(1).parent());
        assertEquals(CHILD, SNAPSHOT.get(2).parent());
        rejects(VERSION_CONFLICT, () -> tree.update(COMPANY, CHILD, 1, OTHER, "changed", "Moved"));
        rejects(ACCESS_DENIED, () -> tree.update(COMPANY, id(191), 2, OTHER, "changed", "Moved"));
        rejects(INVALID_REQUEST, () -> tree.update(COMPANY, CHILD, -1, OTHER, "changed", "Moved"));
    }

    @Test
    void keepsCodeUniqueWithinCorrectScopeAndRejectsMalformedInput() {
        rejects(POLICY_CONFLICT, () -> tree.create(COMPANY, id(95), null, null, ROOT.toString(), "A"));
        rejects(POLICY_CONFLICT, () -> tree.create(DEPARTMENT, id(95), ROOT, null, DEPT.toString(), "A"));
        assertDoesNotThrow(() -> tree.create(DEPARTMENT, id(95), OTHER, null, DEPT.toString(), "A"));
        rejects(INVALID_REQUEST, () -> tree.create(COMPANY, id(95), ROOT, null, "a", "A"));
        rejects(INVALID_REQUEST, () -> tree.create(COMPANY, id(95), null, null, "a\n", "A"));
        rejects(INVALID_REQUEST, () -> tree.create(DEPARTMENT, id(95), ROOT, null, "a", "人".repeat(101)));
    }

    @Test
    void refusesDeactivationWithActiveDependantsOrUnavailableHandover() {
        var unconstrained = (OrganizationTree.DeactivationGuard) ignored -> fail("Must not reach dependency guard");
        rejects(POLICY_CONFLICT, () -> tree.deactivate(COMPANY, ROOT, 2, unconstrained));
        rejects(POLICY_CONFLICT, () -> tree.deactivate(COMPANY, OTHER, 2, unconstrained));
        rejects(POLICY_CONFLICT, () -> tree.deactivate(DEPARTMENT, DEPT, 2, unconstrained));
        rejects(POLICY_CONFLICT, () -> tree.deactivate(DEPARTMENT, SUBDEPT, 2, ignored -> {
            throw new Failure(POLICY_CONFLICT);
        }));
    }

    @Test
    void deactivationChangesOnlyStateAndVersionAndPreservesDisabledDescendants() {
        var full = new ArrayList<>(SNAPSHOT);
        full.add(node(DEPARTMENT, id(70), ROOT, SUBDEPT, DISABLED));
        var seen = new AtomicReference<Node>();
        var ended = new OrganizationTree(TENANT, full).deactivate(DEPARTMENT, SUBDEPT, 2, seen::set);
        assertEquals(DISABLED, ended.state());
        assertEquals(3, ended.version());
        assertEquals(ACTIVE, seen.get().state());
        assertEquals(seen.get().id(), ended.id());
        assertEquals(seen.get().company(), ended.company());
        assertEquals(seen.get().parent(), ended.parent());
        assertEquals(seen.get().name(), ended.name());
    }

    private static Node node(Kind kind, UUID id, UUID company, UUID parent, State state) {
        return new Node(TENANT, kind, id, company, parent, id.toString(), "Synthetic org", state, 2);
    }

    private static UUID id(long suffix) { return new UUID(0, suffix); }
    private static void rejects(ErrorCode code, Executable operation) {
        assertEquals(code, assertThrows(Failure.class, operation).code());
    }
}
