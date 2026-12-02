package de.upb.ra.frontend.javaast;

import com.sun.tools.javac.util.Position;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A model of the code buffer of javac's code generator ({@code com.sun.tools.javac.jvm.Code}) for one method.
 * <p>
 * It keeps the instructions that matter for CAMS (calls, jumps, switches, returns and throws, and placeholders for all
 * other instructions), the jump targets, the line number table and the exception handlers, with the same rules javac
 * uses: pending jumps are resolved at the next instruction, a jump to a goto is redirected, a goto to the next
 * instruction is removed, line numbers are only written when they change, and the live ranges of local variables
 * decide when javac looks at the current position (which writes a pending line number).
 * <p>
 * {@link #sootLines()} then assigns a source line to every instruction the way Soot's bytecode front end
 * ({@code soot.asm.AsmMethodSource}) does: it walks the code depth first along the jumps and the exception
 * handlers and gives every instruction the last line number it has passed.
 */
final class CodeModel {
    static final int OTHER = 0;
    static final int CALL = 1;
    static final int COND_JUMP = 2;
    static final int GOTO = 3;
    static final int SWITCH = 4;
    static final int RETURN_OR_THROW = 5;

    /** One instruction. */
    static final class Insn {
        final int kind;
        final String target;
        final boolean unit;
        int jumpTarget = -1;
        int[] switchTargets;
        boolean withoutLine;

        Insn(int kind, String target, boolean unit) {
            this.kind = kind;
            this.target = target;
            this.unit = unit;
        }
    }

    /** A list of jumps that still need their target (javac: Code.Chain), with the state at the jump. */
    static final class Chain {
        final int pc;
        final Chain next;
        final BitSet defined;

        Chain(int pc, Chain next, BitSet defined) {
            this.pc = pc;
            this.next = next;
            this.defined = defined;
        }
    }

    /** Live ranges of a local variable (javac: Code.LocalVar). Only their existence matters here. */
    private static final class LocalVar {
        final List<int[]> ranges = new ArrayList<>(); // {start, length}, length -1 means open

        boolean isLastRangeInitialized() {
            return !ranges.isEmpty();
        }

        boolean hasOpenRange() {
            return !ranges.isEmpty() && ranges.get(ranges.size() - 1)[1] == -1;
        }

        void openRange(int start) {
            if (!hasOpenRange()) {
                ranges.add(new int[]{start, -1});
            }
        }

        void closeRange(int length) {
            if (isLastRangeInitialized() && length > 0) {
                ranges.get(ranges.size() - 1)[1] = length;
            } else if (!ranges.isEmpty()) {
                ranges.remove(ranges.size() - 1);
            }
        }
    }

    private final com.sun.tools.javac.util.Position.LineMap lineMap;
    final List<Insn> insns = new ArrayList<>();
    private final List<int[]> lineInfo = new ArrayList<>(); // {pc, line}
    private final List<Integer> handlers = new ArrayList<>(); // handler pcs in the order of the exception table

    boolean alive = true;
    Chain pendingJumps = null;
    int pendingStatPos = Position.NOPOS;
    private boolean fixedPc = false;
    BitSet defined = new BitSet();
    private final List<LocalVar> lvar = new ArrayList<>();
    int nextreg = 0;
    private int maxLocals = 0;

    CodeModel(Position.LineMap lineMap) {
        this.lineMap = lineMap;
    }

    int cp() {
        return insns.size();
    }

    // ------------------------------------------------------------------ positions and lines

    void statBegin(int pos) {
        if (pos != Position.NOPOS) {
            pendingStatPos = pos;
        }
    }

    void markStatBegin() {
        if (alive && pendingStatPos != Position.NOPOS) {
            addLineNumber(cp(), lineMap.getLineNumber(pendingStatPos));
        }
        pendingStatPos = Position.NOPOS;
    }

    private void addLineNumber(int pc, int line) {
        if (!lineInfo.isEmpty() && lineInfo.get(lineInfo.size() - 1)[0] == pc) {
            lineInfo.remove(lineInfo.size() - 1);
        }
        if (lineInfo.isEmpty() || lineInfo.get(lineInfo.size() - 1)[1] != line) {
            lineInfo.add(new int[]{pc, line});
        }
    }

    int curCP() {
        if (pendingJumps != null) {
            resolvePending();
        }
        if (pendingStatPos != Position.NOPOS) {
            markStatBegin();
        }
        fixedPc = true;
        return cp();
    }

    int entryPoint() {
        int pc = curCP();
        alive = true;
        return pc;
    }

    int entryPoint(BitSet state) {
        int pc = curCP();
        alive = true;
        setDefined((BitSet) state.clone());
        return pc;
    }

    boolean isAlive() {
        return alive || pendingJumps != null;
    }

    void markDead() {
        alive = false;
    }

    // ------------------------------------------------------------------ instructions

    /** Emits an instruction if the code is alive (javac: Code.emitop). */
    Insn emit(int kind, String target, boolean unit) {
        if (pendingJumps != null) {
            resolvePending();
        }
        if (!alive) {
            return null;
        }
        if (pendingStatPos != Position.NOPOS) {
            markStatBegin();
        }
        Insn insn = new Insn(kind, target, unit);
        insns.add(insn);
        if (kind == RETURN_OR_THROW) {
            markDead();
        }
        return insn;
    }

    void op() {
        emit(OTHER, null, false);
    }

    void unitOp() {
        emit(OTHER, null, true);
    }

    /** javac: Code.branch. A goto takes over the pending jumps (jump to jump). */
    Chain branch(int kind) {
        Chain result = null;
        if (kind == GOTO) {
            result = pendingJumps;
            pendingJumps = null;
        }
        if (kind >= 0 && isAlive()) {
            Insn jump = emit(kind, null, true);
            if (jump != null) {
                result = new Chain(cp() - 1, result, (BitSet) defined.clone());
                fixedPc = false;
                if (kind == GOTO) {
                    alive = false;
                }
            }
        }
        return result;
    }

    /** {@link #branch(int)} with no instruction (javac: dontgoto). */
    static final int DONTGOTO = -1;

    void resolve(Chain chain) {
        pendingJumps = mergeChains(chain, pendingJumps);
    }

    void resolvePending() {
        Chain x = pendingJumps;
        pendingJumps = null;
        resolve(x, cp());
    }

    void resolve(Chain chain, int target) {
        boolean changed = false;
        BitSet newDefined = defined;
        for (; chain != null; chain = chain.next) {
            if (target >= cp()) {
                target = cp();
            } else if (insns.get(target).kind == GOTO && insns.get(target).jumpTarget >= 0) {
                target = insns.get(target).jumpTarget;
            }
            Insn jump = insns.get(chain.pc);
            if (jump.kind == GOTO && chain.pc + 1 == target && target == cp() && !fixedPc) {
                // a goto to the next instruction is not needed
                insns.remove(insns.size() - 1);
                target = target - 1;
                if (chain.next == null) {
                    alive = true;
                    break;
                }
            } else {
                jump.jumpTarget = target;
            }
            fixedPc = true;
            if (cp() == target) {
                changed = true;
                if (alive) {
                    BitSet joined = (BitSet) chain.defined.clone();
                    joined.and(newDefined);
                    newDefined = joined;
                } else {
                    newDefined = chain.defined;
                    alive = true;
                }
            }
        }
        if (changed && newDefined != defined) {
            setDefined((BitSet) newDefined.clone());
        }
    }

    static Chain mergeChains(Chain chain1, Chain chain2) {
        if (chain2 == null) {
            return chain1;
        }
        if (chain1 == null) {
            return chain2;
        }
        // javac keeps chains sorted by decreasing position
        if (chain1.pc < chain2.pc) {
            return new Chain(chain2.pc, mergeChains(chain1, chain2.next), chain2.defined);
        }
        return new Chain(chain1.pc, mergeChains(chain1.next, chain2), chain1.defined);
    }

    void registerHandler(int pc) {
        handlers.add(pc);
    }

    // ------------------------------------------------------------------ local variables

    int newLocal(boolean wide) {
        int reg = nextreg;
        nextreg = reg + (wide ? 2 : 1);
        if (nextreg > maxLocals) {
            maxLocals = nextreg;
        }
        while (lvar.size() <= reg) {
            lvar.add(null);
        }
        lvar.set(reg, new LocalVar());
        defined.clear(reg);
        return reg;
    }

    /** A temporary variable of javac (no debug information, so no live range). */
    int newTemp(boolean wide) {
        int reg = nextreg;
        nextreg = reg + (wide ? 2 : 1);
        if (nextreg > maxLocals) {
            maxLocals = nextreg;
        }
        while (lvar.size() <= reg) {
            lvar.add(null);
        }
        lvar.set(reg, null);
        return reg;
    }

    void newRegSegment() {
        nextreg = maxLocals;
    }

    void setDefined(int reg) {
        LocalVar v = reg < lvar.size() ? lvar.get(reg) : null;
        if (v == null) {
            defined.clear(reg);
        } else {
            defined.set(reg);
            if (!v.isLastRangeInitialized()) {
                v.openRange(cp());
            }
        }
    }

    private void setUndefined(int reg) {
        LocalVar v = reg < lvar.size() ? lvar.get(reg) : null;
        defined.clear(reg);
        if (v != null && v.isLastRangeInitialized()) {
            int[] last = v.ranges.get(v.ranges.size() - 1);
            v.closeRange(cp() - last[0]);
        }
    }

    void setDefined(BitSet newDefined) {
        if (alive && !newDefined.equals(defined)) {
            BitSet diff = (BitSet) defined.clone();
            diff.xor(newDefined);
            for (int reg = diff.nextSetBit(0); reg >= 0; reg = diff.nextSetBit(reg + 1)) {
                if (reg >= nextreg) {
                    defined.clear(reg);
                } else if (defined.get(reg)) {
                    setUndefined(reg);
                } else {
                    setDefined(reg);
                }
            }
        }
    }

    /** javac: Code.endScopes. Looks at the current position (curCP) for every variable that had a live range. */
    void endScopes(int first) {
        int prevNextReg = nextreg;
        nextreg = first;
        for (int reg = nextreg; reg < prevNextReg; reg++) {
            LocalVar v = reg < lvar.size() ? lvar.get(reg) : null;
            if (v != null) {
                if (v.isLastRangeInitialized()) {
                    int length = curCP() - v.ranges.get(v.ranges.size() - 1)[0];
                    if (v.hasOpenRange()) {
                        v.closeRange(length);
                    }
                }
                lvar.set(reg, null);
            }
            defined.clear(reg);
        }
    }

    // ------------------------------------------------------------------ Soot

    /**
     * The source line that Soot gives every instruction ({@code AsmMethodSource.convert}): a depth first walk that
     * starts at the first instruction, follows the jumps (the jump target before the next instruction) and finally
     * the exception handlers (last handler first). An instruction gets the last line number passed on the walk, or
     * -1. Instructions that the walk does not reach get -2.
     */
    int[] sootLines() {
        int n = insns.size();
        int[] lineAtPc = new int[n + 1];
        java.util.Arrays.fill(lineAtPc, -1);
        for (int[] entry : lineInfo) {
            if (entry[0] <= n) {
                lineAtPc[entry[0]] = entry[1];
            }
        }
        int[] result = new int[n];
        java.util.Arrays.fill(result, -2);
        ArrayDeque<int[]> worklist = new ArrayDeque<>(); // {target pc, line}
        Set<Long> edges = new HashSet<>();
        Set<Integer> seenHandlers = new HashSet<>();
        for (int h : handlers) {
            if (seenHandlers.add(h)) {
                worklist.add(new int[]{h, -1});
            }
        }
        worklist.add(new int[]{0, -1});
        int lastLine = -1;
        while (!worklist.isEmpty()) {
            int[] edge = worklist.pollLast();
            if (edge[1] != -1) {
                lastLine = edge[1];
            }
            int pc = edge[0];
            while (pc < n) {
                if (lineAtPc[pc] != -1) {
                    lastLine = lineAtPc[pc];
                }
                if (result[pc] == -2) {
                    result[pc] = lastLine;
                }
                Insn insn = insns.get(pc);
                if (insn.kind == COND_JUMP) {
                    addEdge(worklist, edges, pc, pc + 1, lastLine);
                    addEdge(worklist, edges, pc, insn.jumpTarget, lastLine);
                    break;
                } else if (insn.kind == GOTO) {
                    addEdge(worklist, edges, pc, insn.jumpTarget, lastLine);
                    break;
                } else if (insn.kind == SWITCH) {
                    for (int t : insn.switchTargets) {
                        addEdge(worklist, edges, pc, t, lastLine);
                    }
                    break;
                } else if (insn.kind == RETURN_OR_THROW) {
                    break;
                }
                pc++;
            }
        }
        return result;
    }

    private static void addEdge(ArrayDeque<int[]> worklist, Set<Long> edges, int from, int to, int line) {
        if (to < 0) {
            return;
        }
        if (edges.add(((long) from << 32) | (to & 0xffffffffL))) {
            worklist.add(new int[]{to, line});
        }
    }
}
