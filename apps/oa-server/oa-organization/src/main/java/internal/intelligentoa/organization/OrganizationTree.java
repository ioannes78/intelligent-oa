package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Pure PM-04 preflight. A caller must independently authorize the target and destination, then run
 * against complete tenant facts under the same write-serializing transaction as audit and mutation.
 */
public final class OrganizationTree {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private final UUID tenant;
    private final Map<Key, Node> nodes;

    public OrganizationTree(UUID tenant, List<Node> snapshot) {
        this.tenant = Objects.requireNonNull(tenant);
        if (snapshot == null) throw new Failure(POLICY_CONFLICT);
        Map<Key, Node> indexed = new HashMap<>();
        Set<CodeKey> codes = new HashSet<>();
        for (Node node : snapshot) {
            if (node == null || !tenant.equals(node.tenant())
                    || indexed.putIfAbsent(new Key(node.kind(), node.id()), node) != null
                    || !codes.add(new CodeKey(node.kind(), node.company(), node.code()))) {
                throw new Failure(POLICY_CONFLICT);
            }
        }
        nodes = Map.copyOf(indexed);
    }

    public Node create(Kind kind, UUID serverId, UUID company, UUID parent, String code, String name) {
        if (serverId == null || kind == null || (kind == Kind.COMPANY) != (company == null)) {
            throw new Failure(INVALID_REQUEST);
        }
        validateText(kind, code, name);
        if (nodes.containsKey(new Key(kind, serverId)) || codeUsed(kind, company, code, null)) {
            throw new Failure(POLICY_CONFLICT);
        }
        ensurePlacement(kind, serverId, company, parent);
        return new Node(tenant, kind, serverId, company, parent, code, name, State.ACTIVE, 0);
    }

    /** Moves/renames only the target; company, row identity and history are never reassigned. */
    public Node update(Kind kind, UUID target, long expectedVersion, UUID parent, String code, String name) {
        Node current = writable(kind, target, expectedVersion);
        validateText(kind, code, name);
        if (codeUsed(kind, current.company(), code, target)) throw new Failure(POLICY_CONFLICT);
        ensurePlacement(kind, target, current.company(), parent);
        return new Node(tenant, kind, target, current.company(), parent, code, name, current.state(), current.version() + 1);
    }

    /** Does not cascade or rewrite history. Dependency lookup is server-side, not a request flag. */
    public Node deactivate(Kind kind, UUID target, long expectedVersion, DeactivationGuard guard) {
        Node current = writable(kind, target, expectedVersion);
        ensurePlacement(kind, target, current.company(), current.parent());
        for (Node other : nodes.values()) {
            if (other.state() != State.ACTIVE) continue;
            boolean child = other.kind() == kind && target.equals(other.parent())
                    && Objects.equals(current.company(), other.company());
            boolean housedDepartment = kind == Kind.COMPANY && other.kind() == Kind.DEPARTMENT
                    && target.equals(other.company());
            if (child || housedDepartment) throw new Failure(POLICY_CONFLICT);
        }
        Objects.requireNonNull(guard).assertCanDeactivate(current);
        return new Node(tenant, kind, target, current.company(), current.parent(), current.code(), current.name(),
                State.DISABLED, current.version() + 1);
    }

    private Node writable(Kind kind, UUID id, long version) {
        if (id == null || kind == null || version < 0 || version > MAX_VERSION) throw new Failure(INVALID_REQUEST);
        Node node = nodes.get(new Key(kind, id));
        if (node == null) throw new Failure(ACCESS_DENIED);
        if (node.version() != version || version == MAX_VERSION) throw new Failure(VERSION_CONFLICT);
        if (node.state() != State.ACTIVE) throw new Failure(POLICY_CONFLICT);
        return node;
    }

    private void ensurePlacement(Kind kind, UUID id, UUID company, UUID parent) {
        if (kind == Kind.DEPARTMENT) {
            Node companyNode = nodes.get(new Key(Kind.COMPANY, company));
            if (companyNode == null || companyNode.state() != State.ACTIVE) throw new Failure(POLICY_CONFLICT);
            ensurePlacement(Kind.COMPANY, company, null, companyNode.parent());
        }
        Set<UUID> visited = new HashSet<>();
        visited.add(id);
        UUID current = parent;
        while (current != null) {
            if (!visited.add(current)) throw new Failure(POLICY_CONFLICT);
            Node ancestor = nodes.get(new Key(kind, current));
            if (ancestor == null || ancestor.state() != State.ACTIVE || !Objects.equals(company, ancestor.company())) {
                throw new Failure(POLICY_CONFLICT);
            }
            current = ancestor.parent();
        }
    }

    private boolean codeUsed(Kind kind, UUID company, String code, UUID except) {
        return nodes.values().stream().anyMatch(node -> node.kind() == kind && Objects.equals(node.company(), company)
                && node.code().equals(code) && !node.id().equals(except));
    }

    private static void validateText(Kind kind, String code, String name) {
        if (!text(code, 64) || !text(name, kind == Kind.COMPANY ? 200 : 100)) throw new Failure(INVALID_REQUEST);
    }

    private static boolean text(String value, int max) {
        return value != null && !value.isBlank() && value.codePointCount(0, value.length()) <= max
                && value.codePoints().noneMatch(point -> Character.isISOControl(point)
                || point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE);
    }

    public enum Kind { COMPANY, DEPARTMENT }
    public enum State { ACTIVE, DISABLED }
    public record Node(UUID tenant, Kind kind, UUID id, UUID company, UUID parent, String code, String name,
                       State state, long version) {
        public Node {
            Objects.requireNonNull(tenant);
            Objects.requireNonNull(kind);
            Objects.requireNonNull(id);
            Objects.requireNonNull(state);
            if ((kind == Kind.COMPANY) != (company == null) || version < 0 || version > MAX_VERSION) {
                throw new Failure(POLICY_CONFLICT);
            }
            validateText(kind, code, name);
        }
    }
    private record Key(Kind kind, UUID id) {}
    private record CodeKey(Kind kind, UUID company, String code) {}

    @FunctionalInterface
    public interface DeactivationGuard {
        /** Throw on unknown or active dependencies (e.g. positions, appointments and pending handover). */
        void assertCanDeactivate(Node current);
    }
}
