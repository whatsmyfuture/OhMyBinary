package omb;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** A topologically ordered value graph with XOR parity cancellation and fixed-point MBA identity reduction. */
final class Ssa {
    record Node(Op op, int a, int b, int c) {
        int[] inputs() {
            return switch (op) {
                case X, Y, CONST -> new int[0];
                case SELECT -> new int[]{a, b, c};
                default -> new int[]{a, b};
            };
        }
    }
    final List<Node> nodes = new ArrayList<>();
    final List<String> changes = new ArrayList<>();
    private final Map<Node, Integer> intern = new HashMap<>();
    final int x = append(new Node(Op.X, 0, 0, 0));
    final int y = append(new Node(Op.Y, 0, 0, 0));
    int result = -1;

    private int append(Node node) {
        nodes.add(node);
        return nodes.size() - 1;
    }
    private int unique(Node n) { return intern.computeIfAbsent(n, this::append); }
    int constant(int value) { return unique(new Node(Op.CONST, value, 0, 0)); }
    int binary(Op op, int a, int b) { return append(new Node(op, a, b, 0)); }
    int select(int cond, int yes, int no) { return append(new Node(Op.SELECT, cond, yes, no)); }

    int evaluate(int first, int second) {
        int[] values = new int[nodes.size()];
        for (int i = 0; i < values.length; i++) {
            Node n = nodes.get(i);
            values[i] = switch (n.op) {
                case X -> first;
                case Y -> second;
                case CONST -> n.a;
                case SELECT -> values[n.a] != 0 ? values[n.b] : values[n.c];
                default -> n.op.eval(values[n.a], values[n.b]);
            };
        }
        return values[result];
    }

    private BitSet live() {
        BitSet used = new BitSet();
        used.set(result);
        for (int i = result; i >= 0; i--) {
            if (used.get(i)) for (int child : nodes.get(i).inputs()) used.set(child);
        }
        return used;
    }

    Ssa optimize() {
        // Run algebraic, XOR parity, and MBA identity reductions to a fixed point.
        List<String> allChanges = new ArrayList<>();
        List<Integer> sizes = new ArrayList<>();
        sizes.add(nodes.size());
        Ssa cur = this;
        for (int pass = 0; pass < 8; pass++) {
            Ssa next = cur.rewrite();
            sizes.add(next.nodes.size());
            allChanges.addAll(next.changes);
            boolean stable = pass >= 1 && next.nodes.equals(cur.nodes) && next.result == cur.result;
            cur = next;
            if (stable) break;
        }
        StringBuilder summary = new StringBuilder("SSA nodes: ");
        for (int i = 0; i < Math.min(3, sizes.size()); i++) {
            if (i > 0) summary.append(" -> ");
            summary.append(sizes.get(i));
        }
        if (sizes.size() > 3) summary.append(" -> ").append(sizes.getLast());
        summary.append(" (includes parameters)");
        cur.changes.clear();
        cur.changes.add(summary.toString());
        cur.changes.addAll(allChanges);
        return cur;
    }

    private Ssa rewrite() {
        Ssa out = new Ssa();
        var used = live();
        if (used.cardinality() < nodes.size())
            out.changes.add("Pruned %d unused nodes (ABI parameters retained)".formatted(nodes.size() - used.cardinality()));
        int[] ids = new int[nodes.size()];
        for (int i = used.nextSetBit(0); i >= 0; i = used.nextSetBit(i + 1)) {
            Node n = nodes.get(i);
            ids[i] = switch (n.op) {
                case X -> out.x;
                case Y -> out.y;
                case CONST -> out.constant(n.a);
                case SELECT -> out.choose(ids[n.a], ids[n.b], ids[n.c]);
                default -> out.fold(n.op, ids[n.a], ids[n.b]);
            };
        }
        out.result = ids[result];
        return out;
    }

    private int choose(int condition, int yes, int no) {
        if (yes == no) return yes;
        Node test = nodes.get(condition);
        if (test.op == Op.CONST) return test.a == 0 ? no : yes;
        return unique(new Node(Op.SELECT, condition, yes, no));
    }

    private boolean samePair(Node n1, Node n2) {
        return (n1.a == n2.a && n1.b == n2.b) || (n1.a == n2.b && n1.b == n2.a);
    }

    private int invertOf(int id) {
        Node n = nodes.get(id);
        if (n.op == Op.XOR && nodes.get(n.b).op == Op.CONST && nodes.get(n.b).a == -1) return n.a;
        if (n.op == Op.XOR && nodes.get(n.a).op == Op.CONST && nodes.get(n.a).a == -1) return n.b;
        return -1;
    }

    private int foldMba(Op op, int a, int b) {
        Node lhs = nodes.get(a), rhs = nodes.get(b);
        // (A|B) + (A&B) = A + B ; (A^B) + (A&B) = A | B ; ((A|B)^A) + A = A | B
        if (op == Op.ADD) {
            if ((lhs.op == Op.OR && rhs.op == Op.AND || lhs.op == Op.AND && rhs.op == Op.OR) && samePair(lhs, rhs)) {
                changes.add("MBA: (A|B) + (A&B) -> A + B");
                return fold(Op.ADD, lhs.a, lhs.b);
            }
            if ((lhs.op == Op.XOR && rhs.op == Op.AND || lhs.op == Op.AND && rhs.op == Op.XOR) && samePair(lhs, rhs)) {
                changes.add("MBA: (A^B) + (A&B) -> A | B");
                return fold(Op.OR, lhs.a, lhs.b);
            }
            // (A^B) + 2*(A&B) or (A^B) + ((A&B) << 1) = A + B
            int doubled = matchDoubleAnd(rhs, lhs);
            if (doubled >= 0) return doubled;
            doubled = matchDoubleAnd(lhs, rhs);
            if (doubled >= 0) return doubled;
            // ((A|B)^A) + A = A | B
            if (lhs.op == Op.XOR) {
                int r = matchOrXorAdd(lhs, b);
                if (r >= 0) return r;
            }
            if (rhs.op == Op.XOR) {
                int r = matchOrXorAdd(rhs, a);
                if (r >= 0) return r;
            }
        }
        // (A|B) - (A&B) = A ^ B ; A - (A - (A&B)) = A & B
        if (op == Op.SUB) {
            if (lhs.op == Op.OR && rhs.op == Op.AND && samePair(lhs, rhs)) {
                changes.add("MBA: (A|B) - (A&B) -> A ^ B");
                return fold(Op.XOR, lhs.a, lhs.b);
            }
            if (rhs.op == Op.SUB && rhs.a == a) {
                changes.add("MBA: A - (A - X) -> X");
                return rhs.b;
            }
        }
        // Absorption: (A|B) & A = A ; (A&B) | A = A ; ((A^B)|B) = A|B
        if (op == Op.AND) {
            if (lhs.op == Op.OR && (lhs.a == b || lhs.b == b)) { changes.add("MBA: (A|B)&A -> A"); return b; }
            if (rhs.op == Op.OR && (rhs.a == a || rhs.b == a)) { changes.add("MBA: A&(A|B) -> A"); return a; }
        }
        if (op == Op.OR) {
            if (lhs.op == Op.AND && (lhs.a == b || lhs.b == b)) { changes.add("MBA: (A&B)|A -> A"); return b; }
            if (rhs.op == Op.AND && (rhs.a == a || rhs.b == a)) { changes.add("MBA: A|(A&B) -> A"); return a; }
            if (lhs.op == Op.XOR && (lhs.a == b || lhs.b == b)) {
                changes.add("MBA: (A^B)|B -> A|B");
                return fold(Op.OR, lhs.a, lhs.b);
            }
            if (rhs.op == Op.XOR && (rhs.a == a || rhs.b == a)) {
                changes.add("MBA: A|(A^B) -> A|B");
                return fold(Op.OR, rhs.a, rhs.b);
            }
        }
        // De Morgan on NOT (encoded as XOR with -1): ~(~A | ~B) = A&B, ~(~A & ~B) = A|B
        if (op == Op.XOR && rhs.op == Op.CONST && rhs.a == -1) {
            if (lhs.op == Op.OR || lhs.op == Op.AND) {
                int na = invertOf(lhs.a), nb = invertOf(lhs.b);
                if (na >= 0 && nb >= 0) {
                    Op dual = lhs.op == Op.OR ? Op.AND : Op.OR;
                    changes.add("MBA: De Morgan ~(~A " + lhs.op.symbol + " ~B) -> A " + dual.symbol + " B");
                    return fold(dual, na, nb);
                }
            }
        }
        return -1;
    }

    private int matchDoubleAnd(Node maybeDouble, Node maybeXor) {
        if (maybeXor.op != Op.XOR) return -1;
        Node inner = null;
        if (maybeDouble.op == Op.SHL && nodes.get(maybeDouble.b).op == Op.CONST && nodes.get(maybeDouble.b).a == 1)
            inner = nodes.get(maybeDouble.a);
        else if (maybeDouble.op == Op.MUL && nodes.get(maybeDouble.b).op == Op.CONST && nodes.get(maybeDouble.b).a == 2)
            inner = nodes.get(maybeDouble.a);
        else if (maybeDouble.op == Op.ADD && maybeDouble.a == maybeDouble.b)
            inner = nodes.get(maybeDouble.a);
        if (inner != null && inner.op == Op.AND && samePair(inner, maybeXor)) {
            changes.add("MBA: (A^B) + 2*(A&B) -> A + B");
            return fold(Op.ADD, maybeXor.a, maybeXor.b);
        }
        return -1;
    }

    private int matchOrXorAdd(Node xorNode, int other) {
        if (xorNode.b == other && nodes.get(xorNode.a).op == Op.OR) {
            Node orN = nodes.get(xorNode.a);
            if (orN.a == other || orN.b == other) {
                changes.add("MBA: ((A|B)^A) + A -> A | B");
                return xorNode.a;
            }
        }
        if (xorNode.a == other && nodes.get(xorNode.b).op == Op.OR) {
            Node orN = nodes.get(xorNode.b);
            if (orN.a == other || orN.b == other) {
                changes.add("MBA: (A^(A|B)) + A -> A | B");
                return xorNode.b;
            }
        }
        return -1;
    }

    private int fold(Op op, int a, int b) {
        Node lhs = nodes.get(a), rhs = nodes.get(b);
        if (op == Op.XOR) {
            int mba = foldMba(op, a, b);
            if (mba >= 0) return mba;
            return xor(a, b);
        }
        if (lhs.op == Op.CONST && rhs.op == Op.CONST) return constant(op.eval(lhs.a, rhs.a));
        if (a == b) {
            switch (op) {
                case SUB, LT, GT, NE -> { return constant(0); }
                case EQ, GE, LE -> { return constant(1); }
                case AND, OR -> { return a; }
                default -> { }
            }
        }
        boolean symmetric = switch (op) {
            case ADD, MUL, AND, OR, EQ, NE -> true;
            default -> false;
        };
        if (symmetric && (lhs.op == Op.CONST || (rhs.op != Op.CONST && a > b)))
            return fold(op, b, a);
        int mba = foldMba(op, a, b);
        if (mba >= 0) return mba;
        if (rhs.op == Op.CONST) {
            int k = rhs.a;
            if (k == 0) {
                switch (op) {
                    case ADD, SUB, OR, SHL, SHR -> { return a; }
                    case AND, MUL -> { return b; }
                    default -> { }
                }
            }
            if ((op == Op.MUL && k == 1) || (op == Op.AND && k == -1)) return a;
            if (op == Op.OR && k == -1) return b;
            if (op == Op.SUB) return fold(Op.ADD, a, constant(-k));
            if (op == lhs.op && symmetric && nodes.get(lhs.b).op == Op.CONST)
                return fold(op, lhs.a, constant(op.eval(nodes.get(lhs.b).a, k)));
        }
        return unique(new Node(op, a, b, 0));
    }

    // Descending SSA IDs ensure each XOR node is visited at most once, even on shared DAGs.
    private int xor(int a, int b) {
        BitSet odd = new BitSet();
        odd.flip(a);
        odd.flip(b);
        int k = 0, constants = 0, pairs = a == b ? 1 : 0;
        for (int i = odd.length() - 1; i >= 0; i = odd.previousSetBit(i - 1)) {
            Node node = nodes.get(i);
            if (node.op == Op.CONST) {
                k ^= node.a;
                constants++;
                odd.clear(i);
            } else if (node.op == Op.XOR) {
                odd.clear(i);
                for (int term : node.inputs()) {
                    if (odd.get(term)) pairs++;
                    odd.flip(term);
                }
            }
        }
        int value = -1;
        for (int i = odd.nextSetBit(0); i >= 0; i = odd.nextSetBit(i + 1))
            value = value < 0 ? i : unique(new Node(Op.XOR, value, i, 0));
        if (pairs > 0 || constants > 1 || (constants == 1 && k == 0)) {
            changes.add("XOR: cancelled pairs=%d, constants=%d, remaining terms=%d, mask=0x%08x"
                .formatted(pairs, constants, odd.cardinality(), k));
        }
        if (value < 0) return constant(k);
        return k == 0 ? value : unique(new Node(Op.XOR, value, constant(k), 0));
    }
}
