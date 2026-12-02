package de.upb.ra.frontend.javaast;

import com.sun.tools.javac.code.Attribute;
import com.sun.tools.javac.code.Flags;
import com.sun.tools.javac.code.Kinds;
import com.sun.tools.javac.code.Symbol;
import com.sun.tools.javac.code.Symbol.ClassSymbol;
import com.sun.tools.javac.code.Symbol.MethodSymbol;
import com.sun.tools.javac.code.Symbol.OperatorSymbol;
import com.sun.tools.javac.code.Symbol.VarSymbol;
import com.sun.tools.javac.code.Symtab;
import com.sun.tools.javac.code.Type;
import com.sun.tools.javac.code.TypeTag;
import com.sun.tools.javac.code.Types;
import com.sun.tools.javac.comp.AttrContext;
import com.sun.tools.javac.comp.Env;
import com.sun.tools.javac.comp.Resolve;
import com.sun.tools.javac.jvm.ByteCodes;
import com.sun.tools.javac.tree.JCTree;
import com.sun.tools.javac.tree.JCTree.*;
import com.sun.tools.javac.tree.TreeInfo;
import com.sun.tools.javac.util.Names;
import com.sun.tools.javac.util.Position;
import de.upb.ra.api.frontend.CallSite;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Walks the desugared syntax tree of one class (after javac's Lower, TransTypes and LambdaToMethod phases) and
 * computes the facts that Soot reads from the class file that javac writes for this tree.
 * <p>
 * The walk follows javac's code generator ({@code com.sun.tools.javac.jvm.Gen}) statement by statement and
 * expression by expression, and records the instructions in a {@link CodeModel}: calls, jumps, switches, returns and
 * throws, and placeholders for the other instructions. This gives every call as often as it is in the bytecode
 * (instance field initializers are copied into every constructor that calls {@code super(...)}, {@code finally}
 * blocks are copied to every exit of the try statement, code that javac does not generate is left out) and the line
 * number table of the method. The source line of every call is then the line Soot gives it
 * ({@link CodeModel#sootLines()}), and its target is resolved like Soot resolves a method reference
 * ({@link SootStyleResolver}). No bytecode is produced.
 */
final class BytecodeEmulator {
    private static final String REQUIRE_NON_NULL = "java.util.Objects: java.lang.Object requireNonNull(java.lang.Object)";
    private static final String STRING_VALUE_OF = "java.lang.String: java.lang.String valueOf(java.lang.Object)";
    private static final String INVOKE_DYNAMIC = "soot.dummy.InvokeDynamic: ";
    /** Lombok's post compiler removes these calls from the bytecode that javac writes. */
    private static final Set<String> REMOVED_BY_LOMBOK = Set.of(
            "lombok.Lombok: java.lang.RuntimeException sneakyThrow(java.lang.Throwable)",
            "lombok.Lombok: java.lang.Object preventNullAnalysis(java.lang.Object)");

    private final Types types;
    private final Symtab syms;
    private final Names names;
    private final Resolve resolve;
    private final SootStyleResolver resolver;

    /** Soot numbers the classes it creates for lambdas and method references (LambdaMetaFactory). */
    private int lambdaCounter = 0;

    // the class being translated
    private ClassSymbol currentClass;
    private Position.LineMap lineMap;
    private Env<AttrContext> attrEnv;

    // the method being translated
    private CodeModel code;
    private Map<VarSymbol, Integer> registers;
    private Deque<Scope> scopes;

    // ------------------------------------------------------------------ environments (javac: Env<GenContext>)

    /** What happens when code leaves a try or synchronized statement (javac: GenFinalizer). */
    private abstract static class Finalizer {
        abstract void gen();

        abstract void genLast();

        abstract boolean hasFinalizer();

        void afterBody() {
        }
    }

    /** A statement that jumps can target or leave (loop, switch, label, try, synchronized). */
    private static final class Scope {
        final JCTree tree;
        Finalizer finalizer;
        List<Integer> gaps;
        boolean isSwitch;
        CodeModel.Chain exit;
        CodeModel.Chain cont;

        Scope(JCTree tree) {
            this.tree = tree;
        }
    }

    // ------------------------------------------------------------------ items (javac: Items)

    private static final int STACK = 0;
    private static final int VOID = 1;
    private static final int LOCAL = 2;
    private static final int CONST = 3;
    private static final int COND = 4;
    private static final int MEMBER = 5; // field or array element, not loaded yet
    private static final int ASSIGN = 6;

    /** A value during code generation, possibly not yet loaded on the operand stack. */
    private static final class Item {
        final int kind;
        int reg;
        Cond cond;
        Item lhs;

        Item(int kind) {
            this.kind = kind;
        }
    }

    private static final int OP_COND = 0;
    private static final int OP_GOTO = 1;
    private static final int OP_DONTGOTO = 2;

    /** A condition with its pending jumps (javac: CondItem). */
    private static final class Cond {
        final int opcode;
        final CodeModel.Chain trueJumps;
        final CodeModel.Chain falseJumps;

        Cond(int opcode, CodeModel.Chain trueJumps, CodeModel.Chain falseJumps) {
            this.opcode = opcode;
            this.trueJumps = trueJumps;
            this.falseJumps = falseJumps;
        }

        boolean isTrue() {
            return falseJumps == null && opcode == OP_GOTO;
        }

        boolean isFalse() {
            return trueJumps == null && opcode == OP_DONTGOTO;
        }

        Cond negate() {
            int op = opcode == OP_GOTO ? OP_DONTGOTO : opcode == OP_DONTGOTO ? OP_GOTO : OP_COND;
            return new Cond(op, falseJumps, trueJumps);
        }
    }

    private static Item stackItem() {
        return new Item(STACK);
    }

    private static Item condItem(Cond c) {
        Item i = new Item(COND);
        i.cond = c;
        return i;
    }

    private CodeModel.Chain branch(int opcode) {
        return code.branch(opcode == OP_GOTO ? CodeModel.GOTO : opcode == OP_DONTGOTO ? CodeModel.DONTGOTO : CodeModel.COND_JUMP);
    }

    private CodeModel.Chain jumpTrue(Cond c) {
        return CodeModel.mergeChains(c.trueJumps, branch(c.opcode));
    }

    private CodeModel.Chain jumpFalse(Cond c) {
        return CodeModel.mergeChains(c.falseJumps, branch(c.negate().opcode));
    }

    private Item load(Item item) {
        switch (item.kind) {
            case LOCAL, CONST, MEMBER -> code.op();
            case COND -> {
                Cond c = item.cond;
                CodeModel.Chain trueChain = null;
                CodeModel.Chain falseChain = jumpFalse(c);
                if (!c.isFalse()) {
                    code.resolve(c.trueJumps);
                    code.op(); // iconst_1
                    trueChain = code.branch(CodeModel.GOTO);
                }
                if (falseChain != null) {
                    code.resolve(falseChain);
                    code.op(); // iconst_0
                }
                code.resolve(trueChain);
            }
            case ASSIGN -> {
                code.op(); // dup
                store(item.lhs);
            }
            default -> {
                return item;
            }
        }
        return stackItem();
    }

    private void drop(Item item) {
        switch (item.kind) {
            case STACK -> code.op(); // pop
            case COND -> {
                load(item);
                code.op();
            }
            case ASSIGN -> store(item.lhs);
            default -> {
            }
        }
    }

    private void store(Item lvalue) {
        code.unitOp();
        if (lvalue.kind == LOCAL && lvalue.reg >= 0) {
            code.setDefined(lvalue.reg);
        }
    }

    private Cond mkCond(Item item) {
        if (item.kind == COND) {
            return item.cond;
        }
        if (item.kind == CONST && item.cond != null) {
            return item.cond;
        }
        load(item);
        return new Cond(OP_COND, null, null);
    }

    BytecodeEmulator(Types types, Symtab syms, Names names, Resolve resolve, SootStyleResolver resolver) {
        this.types = types;
        this.syms = syms;
        this.names = names;
        this.resolve = resolve;
        this.resolver = resolver;
    }

    // ------------------------------------------------------------------ classes and methods

    JavaAstFacts.Unit translate(JCClassDecl cdef, Env<AttrContext> env) {
        this.currentClass = cdef.sym;
        this.lineMap = env.toplevel.lineMap;
        this.attrEnv = env;

        // javac: Gen.normalizeDefs
        List<JCTree> initCode = new ArrayList<>();
        List<JCTree> clinitCode = new ArrayList<>();
        List<JCMethodDecl> methods = new ArrayList<>();
        for (JCTree def : cdef.defs) {
            switch (def.getTag()) {
                case BLOCK -> {
                    JCBlock block = (JCBlock) def;
                    if ((block.flags & Flags.STATIC) != 0) {
                        clinitCode.add(block);
                    } else if ((block.flags & Flags.SYNTHETIC) == 0) {
                        initCode.add(block);
                    }
                }
                case METHODDEF -> methods.add((JCMethodDecl) def);
                case VARDEF -> {
                    JCVariableDecl vdef = (JCVariableDecl) def;
                    if (vdef.init != null) {
                        if ((vdef.sym.flags() & Flags.STATIC) == 0) {
                            initCode.add(vdef);
                        } else if (vdef.sym.getConstValue() == null) {
                            clinitCode.add(vdef);
                        }
                    }
                }
                default -> {
                }
            }
        }

        List<JavaAstFacts.Method> facts = new ArrayList<>();
        for (JCMethodDecl md : methods) {
            facts.add(translateMethod(md, initCode));
        }
        if (!clinitCode.isEmpty()) {
            facts.add(translateClinit(clinitCode));
        }
        return new JavaAstFacts.Unit(resolver.className(currentClass), facts);
    }

    private void startMethod() {
        code = new CodeModel(lineMap);
        registers = new HashMap<>();
        scopes = new ArrayDeque<>();
    }

    private JavaAstFacts.Method translateMethod(JCMethodDecl md, List<JCTree> initCode) {
        MethodSymbol msym = md.sym;
        String id = resolver.className(currentClass) + ": " + resolver.subSignature(msym);
        List<String> annotations = annotationNames(msym.getDeclarationAttributes());
        List<String> parameterAnnotations = parameterAnnotationNames(msym);
        if (md.body == null) {
            return new JavaAstFacts.Method(id, annotations, parameterAnnotations, List.of(), -1);
        }
        startMethod();
        // javac: Gen.initCode
        if ((md.mods.flags & Flags.STATIC) == 0) {
            code.setDefined(code.newLocal(false));
        }
        for (JCVariableDecl param : md.params) {
            int reg = code.newLocal(isWide(param.sym.type));
            registers.put(param.sym, reg);
            code.setDefined(reg);
        }
        scopes.push(new Scope(md));

        JCStatement firstConstructorCall = msym.isConstructor() ? firstConstructorCall(md) : null;
        boolean initial = firstConstructorCall != null && TreeInfo.name(
                ((JCMethodInvocation) ((JCExpressionStatement) firstConstructorCall).expr).meth) != names._this;
        // javac: genStat(tree.body) for the block of the method (no end of scopes)
        code.statBegin(md.body.pos);
        for (JCStatement stat : md.body.stats) {
            genStat(stat);
            if (initial && stat == firstConstructorCall) {
                for (JCTree init : initCode) {
                    genInitializer(init);
                }
            }
        }
        if (code.isAlive()) {
            code.statBegin(TreeInfo.endPos(md.body));
            if (msym.getReturnType().hasTag(TypeTag.VOID)) {
                code.emit(CodeModel.RETURN_OR_THROW, null, true);
            }
        }
        return finish(id, annotations, parameterAnnotations);
    }

    private JavaAstFacts.Method translateClinit(List<JCTree> clinitCode) {
        startMethod();
        scopes.push(new Scope(null));
        code.statBegin(clinitCode.get(0).pos);
        for (JCTree init : clinitCode) {
            genInitializer(init);
        }
        if (code.isAlive()) {
            code.emit(CodeModel.RETURN_OR_THROW, null, true);
        }
        return finish(resolver.className(currentClass) + ": void <clinit>()", List.of(), List.of());
    }

    private JavaAstFacts.Method finish(String id, List<String> annotations, List<String> parameterAnnotations) {
        int[] lines = code.sootLines();
        List<CallSite> calls = new ArrayList<>();
        int minLine = Integer.MAX_VALUE;
        for (int pc = 0; pc < lines.length; pc++) {
            if (lines[pc] == -2) {
                continue; // Soot does not reach this instruction
            }
            CodeModel.Insn insn = code.insns.get(pc);
            if (insn.kind == CodeModel.CALL) {
                calls.add(new CallSite(insn.target, insn.withoutLine ? -1 : lines[pc]));
            }
            if (insn.unit && lines[pc] >= 0 && lines[pc] < minLine) {
                minLine = lines[pc];
            }
        }
        return new JavaAstFacts.Method(id, annotations, parameterAnnotations, List.copyOf(calls),
                minLine == Integer.MAX_VALUE ? -1 : minLine);
    }

    /** Field initializers and initializer blocks that javac moves into constructors and {@code <clinit>}. */
    private void genInitializer(JCTree init) {
        if (init instanceof JCVariableDecl vdef) {
            if (!code.isAlive()) {
                return;
            }
            boolean isStatic = (vdef.sym.flags() & Flags.STATIC) != 0;
            // javac: make.at(vdef.pos()) for instance fields (start of the declaration), make.at(vdef.pos) for static fields
            code.statBegin(isStatic ? vdef.pos : TreeInfo.getStartPos(vdef));
            if (!isStatic) {
                code.op(); // load this
            }
            load(genExpr(vdef.init));
            code.unitOp(); // store the field
        } else {
            genStat(init);
        }
    }

    /** The {@code this(...)} or {@code super(...)} call that starts a constructor. */
    private JCStatement firstConstructorCall(JCMethodDecl md) {
        for (JCStatement stat : md.body.stats) {
            if (stat instanceof JCExpressionStatement exec && exec.expr instanceof JCMethodInvocation app) {
                com.sun.tools.javac.util.Name name = TreeInfo.name(app.meth);
                if (name == names._this || name == names._super) {
                    return stat;
                }
            }
        }
        return null;
    }

    private boolean isWide(Type t) {
        return t.hasTag(TypeTag.LONG) || t.hasTag(TypeTag.DOUBLE);
    }

    private int newLocal(VarSymbol v) {
        int reg = code.newLocal(isWide(v.type));
        registers.put(v, reg);
        return reg;
    }

    // ------------------------------------------------------------------ statements

    private void genStats(com.sun.tools.javac.util.List<? extends JCTree> stats) {
        for (JCTree stat : stats) {
            genStat(stat);
        }
    }

    private void genStat(JCTree tree) {
        if (code.isAlive()) {
            code.statBegin(tree.pos);
            genDef(tree);
        } else if (!scopes.isEmpty() && scopes.peek().isSwitch && tree instanceof JCVariableDecl vdef) {
            newLocal(vdef.sym);
        }
    }

    private void genDef(JCTree tree) {
        switch (tree.getTag()) {
            case BLOCK -> {
                JCBlock block = (JCBlock) tree;
                int limit = code.nextreg;
                genStats(block.stats);
                code.statBegin(block.endpos);
                code.endScopes(limit);
                code.pendingStatPos = Position.NOPOS;
            }
            case VARDEF -> {
                JCVariableDecl vdef = (JCVariableDecl) tree;
                VarSymbol v = vdef.sym;
                if (vdef.init != null) {
                    // with debug information (-g) javac also initializes constant variables
                    int reg = newLocal(v);
                    load(genExpr(vdef.init));
                    markWideningStore(vdef.init, v.type);
                    code.unitOp();
                    code.setDefined(reg);
                } else {
                    newLocal(v);
                }
            }
            case EXEC -> {
                JCExpression e = ((JCExpressionStatement) tree).expr;
                if (e.hasTag(JCTree.Tag.POSTINC)) {
                    ((JCUnary) e).setTag(JCTree.Tag.PREINC);
                } else if (e.hasTag(JCTree.Tag.POSTDEC)) {
                    ((JCUnary) e).setTag(JCTree.Tag.PREDEC);
                }
                drop(genExpr(e));
            }
            case IF -> genIf((JCIf) tree);
            case WHILELOOP -> {
                JCWhileLoop loop = (JCWhileLoop) tree;
                genLoop(loop, loop.body, loop.cond, com.sun.tools.javac.util.List.nil(), true);
            }
            case DOLOOP -> {
                JCDoWhileLoop loop = (JCDoWhileLoop) tree;
                genLoop(loop, loop.body, loop.cond, com.sun.tools.javac.util.List.nil(), false);
            }
            case FORLOOP -> {
                JCForLoop loop = (JCForLoop) tree;
                int limit = code.nextreg;
                genStats(loop.init);
                genLoop(loop, loop.body, loop.cond, loop.step, true);
                code.endScopes(limit);
            }
            case LABELLED -> {
                Scope scope = new Scope(tree);
                scopes.push(scope);
                genStat(((JCLabeledStatement) tree).body);
                scopes.pop();
                if (scope.exit != null) {
                    code.resolve(scope.exit);
                }
            }
            case SWITCH -> {
                JCSwitch sw = (JCSwitch) tree;
                handleSwitch(tree, sw.selector, sw.cases);
            }
            case TRY -> visitTry((JCTry) tree);
            case SYNCHRONIZED -> visitSynchronized((JCSynchronized) tree);
            case RETURN -> visitReturn((JCReturn) tree);
            case THROW -> {
                load(genExpr(((JCThrow) tree).expr));
                code.statBegin(tree.pos);
                code.emit(CodeModel.RETURN_OR_THROW, null, true);
            }
            case BREAK -> {
                Scope target = unwindBreak(((JCBreak) tree).target);
                target.exit = CodeModel.mergeChains(code.branch(CodeModel.GOTO), target.exit);
                endFinalizerGaps(target);
            }
            case CONTINUE -> {
                Scope target = unwindBreak(((JCContinue) tree).target);
                target.cont = CodeModel.mergeChains(code.branch(CodeModel.GOTO), target.cont);
                endFinalizerGaps(target);
            }
            case YIELD -> {
                JCYield yield = (JCYield) tree;
                load(genExpr(yield.value));
                Scope target = unwindBreak(yield.target);
                target.exit = CodeModel.mergeChains(code.branch(CodeModel.GOTO), target.exit);
                endFinalizerGaps(target);
            }
            case ASSERT -> throw new IllegalStateException("assert must be lowered by javac");
            case FOREACHLOOP -> throw new IllegalStateException("enhanced for loops must be lowered by javac");
            default -> {
                // skip, class definitions (translated on their own)
            }
        }
    }

    private void visitReturn(JCReturn tree) {
        int limit = code.nextreg;
        int tmpPos = code.pendingStatPos;
        Scope target;
        if (tree.expr != null) {
            load(genExpr(tree.expr));
            boolean hasFinally = hasFinally();
            if (hasFinally) {
                code.newTemp(isWide(tree.expr.type));
                code.unitOp(); // store the result in a temporary variable
            }
            target = unwind(null);
            code.pendingStatPos = tmpPos;
            if (hasFinally) {
                code.op(); // load the result
            }
        } else {
            target = unwind(null);
            code.pendingStatPos = tmpPos;
        }
        code.emit(CodeModel.RETURN_OR_THROW, null, true);
        endFinalizerGaps(target);
        code.endScopes(limit);
    }

    private boolean hasFinally() {
        for (Scope s : scopes) {
            if (s.finalizer != null && s.finalizer.hasFinalizer()) {
                return true;
            }
        }
        return false;
    }

    /** javac: Gen.unwind. Generates the finalizers of all scopes up to the target (null: the method). */
    private Scope unwind(JCTree target) {
        List<Scope> list = new ArrayList<>(scopes); // innermost first
        Scope last = null;
        for (Scope scope : list) {
            genFinalizer(scope);
            last = scope;
            if (target != null && scope.tree == target) {
                break;
            }
        }
        return last;
    }

    private Scope unwindBreak(JCTree target) {
        int tmpPos = code.pendingStatPos;
        Scope result = unwind(target);
        code.pendingStatPos = tmpPos;
        return result;
    }

    private void genFinalizer(Scope scope) {
        if (code.isAlive() && scope.finalizer != null) {
            scope.finalizer.gen();
        }
    }

    private void endFinalizerGap(Scope scope) {
        if (scope.gaps != null && scope.gaps.size() % 2 == 1) {
            scope.gaps.add(code.curCP());
        }
    }

    private void endFinalizerGaps(Scope target) {
        for (Scope scope : new ArrayList<>(scopes)) {
            endFinalizerGap(scope);
            if (scope == target) {
                break;
            }
        }
    }

    /** Runs the statement in the scopes outside of the given scope (javac: the old environment of a finalizer). */
    private void genStatOutside(Scope scope, JCTree stat) {
        Deque<Scope> saved = scopes;
        Deque<Scope> outer = new ArrayDeque<>();
        for (Iterator<Scope> it = saved.descendingIterator(); it.hasNext(); ) {
            Scope s = it.next();
            if (s == scope) {
                break;
            }
            outer.push(s);
        }
        scopes = outer;
        genStat(stat);
        scopes = saved;
    }

    private void genIf(JCIf tree) {
        int limit = code.nextreg;
        CodeModel.Chain thenExit = null;
        Cond c = genCond(tree.cond);
        CodeModel.Chain elseChain = jumpFalse(c);
        if (!c.isFalse()) {
            code.resolve(c.trueJumps);
            genStat(tree.thenpart);
            thenExit = code.branch(CodeModel.GOTO);
        }
        if (elseChain != null) {
            code.resolve(elseChain);
            if (tree.elsepart != null) {
                genStat(tree.elsepart);
            }
        }
        code.resolve(thenExit);
        code.endScopes(limit);
    }

    private void genLoop(JCStatement loop, JCStatement body, JCExpression cond,
                         com.sun.tools.javac.util.List<JCExpressionStatement> step, boolean testFirst) {
        Scope scope = new Scope(loop);
        scopes.push(scope);
        int startpc = code.entryPoint();
        if (testFirst) {
            Cond c;
            if (cond != null) {
                code.statBegin(cond.pos);
                c = genCond(cond);
            } else {
                c = new Cond(OP_GOTO, null, null);
            }
            CodeModel.Chain loopDone = jumpFalse(c);
            code.resolve(c.trueJumps);
            genStat(body);
            code.resolve(scope.cont);
            genStats(step);
            code.resolve(code.branch(CodeModel.GOTO), startpc);
            code.resolve(loopDone);
        } else {
            genStat(body);
            code.resolve(scope.cont);
            if (code.isAlive()) {
                Cond c;
                if (cond != null) {
                    code.statBegin(cond.pos);
                    c = genCond(cond);
                } else {
                    c = new Cond(OP_GOTO, null, null);
                }
                code.resolve(jumpTrue(c), startpc);
                code.resolve(c.falseJumps);
            }
        }
        scopes.pop();
        if (scope.exit != null) {
            code.resolve(scope.exit);
        }
    }

    private void handleSwitch(JCTree swtch, JCExpression selector, com.sun.tools.javac.util.List<JCCase> cases) {
        int limit = code.nextreg;
        Item sel = genExpr(selector);
        if (cases.isEmpty()) {
            drop(load(sel));
        } else {
            load(sel);
            Scope scope = new Scope(swtch);
            scope.isSwitch = true;
            code.curCP();
            CodeModel.Insn switchInsn = code.emit(CodeModel.SWITCH, null, true);
            BitSet stateSwitch = (BitSet) code.defined.clone();
            code.markDead();
            scopes.push(scope);
            TreeMap<Integer, Integer> targetByValue = new TreeMap<>();
            int defaultPc = -1;
            for (JCCase c : cases) {
                int pc = code.entryPoint(stateSwitch);
                for (JCCaseLabel label : c.labels) {
                    if (label instanceof JCExpression e && e.type.constValue() instanceof Number n) {
                        targetByValue.put(n.intValue(), pc);
                    } else {
                        defaultPc = pc;
                    }
                }
                genStats(c.stats);
            }
            scopes.pop();
            if (scope.exit != null) {
                code.resolve(scope.exit);
            }
            if (defaultPc < 0) {
                defaultPc = code.entryPoint(stateSwitch);
            }
            if (switchInsn != null) {
                int[] targets = new int[targetByValue.size() + 1];
                targets[0] = defaultPc;
                int i = 1;
                for (int pc : targetByValue.values()) {
                    targets[i++] = pc;
                }
                switchInsn.switchTargets = targets;
            }
        }
        code.endScopes(limit);
    }

    private void visitTry(JCTry tree) {
        Scope scope = new Scope(tree);
        scope.gaps = new ArrayList<>();
        scope.finalizer = new Finalizer() {
            @Override
            void gen() {
                scope.gaps.add(code.curCP());
                genLast();
            }

            @Override
            void genLast() {
                if (tree.finalizer != null) {
                    genStatOutside(scope, tree.finalizer);
                }
            }

            @Override
            boolean hasFinalizer() {
                return tree.finalizer != null;
            }

            @Override
            void afterBody() {
                if (tree.finalizer != null && (tree.finalizer.flags & Flags.BODY_ONLY_FINALIZE) != 0) {
                    scope.finalizer = null;
                }
            }
        };
        scopes.push(scope);
        genTry(tree.body, tree.catchers, scope);
        scopes.pop();
    }

    private void visitSynchronized(JCSynchronized tree) {
        int limit = code.nextreg;
        code.newTemp(false);
        load(genExpr(tree.lock));
        code.op(); // dup
        code.op(); // store the lock
        code.unitOp(); // monitorenter
        Scope scope = new Scope(tree);
        scope.gaps = new ArrayList<>();
        scope.finalizer = new Finalizer() {
            @Override
            void gen() {
                genLast();
                scope.gaps.add(code.curCP());
            }

            @Override
            void genLast() {
                if (code.isAlive()) {
                    code.op(); // load the lock
                    code.unitOp(); // monitorexit
                }
            }

            @Override
            boolean hasFinalizer() {
                return true;
            }
        };
        scopes.push(scope);
        genTry(tree.body, com.sun.tools.javac.util.List.nil(), scope);
        scopes.pop();
        code.endScopes(limit);
    }

    /** javac: Gen.genTry. */
    private void genTry(JCTree body, com.sun.tools.javac.util.List<JCCatch> catchers, Scope scope) {
        int limit = code.nextreg;
        int startpc = code.curCP();
        BitSet stateTry = (BitSet) code.defined.clone();
        genStat(body);
        int endpc = code.curCP();
        code.statBegin(TreeInfo.endPos(body));
        genFinalizer(scope);
        code.statBegin(TreeInfo.endPos(scope.tree));
        boolean actualTry = scope.tree.hasTag(JCTree.Tag.TRY);
        CodeModel.Chain exitChain = (startpc == endpc && actualTry)
                ? code.branch(CodeModel.DONTGOTO) : code.branch(CodeModel.GOTO);
        endFinalizerGap(scope);
        if (scope.finalizer != null) {
            scope.finalizer.afterBody();
        }
        boolean hasFinalizer = scope.finalizer != null && scope.finalizer.hasFinalizer();
        if (startpc != endpc) {
            for (com.sun.tools.javac.util.List<JCCatch> l = catchers; l.nonEmpty(); l = l.tail) {
                code.entryPoint(stateTry);
                genCatch(l.head);
                genFinalizer(scope);
                if (hasFinalizer || l.tail.nonEmpty()) {
                    code.statBegin(TreeInfo.endPos(scope.tree));
                    exitChain = CodeModel.mergeChains(exitChain, code.branch(CodeModel.GOTO));
                }
                endFinalizerGap(scope);
            }
        }
        if (hasFinalizer && (startpc != endpc || !actualTry)) {
            code.newRegSegment();
            int catchallpc = code.entryPoint(stateTry);
            code.registerHandler(catchallpc);
            int firstPos = actualTry ? TreeInfo.finalizerPos(scope.tree, TreeInfo.PosKind.FIRST_STAT_POS)
                    : TreeInfo.endPos(((JCSynchronized) scope.tree).body);
            int endPos = actualTry ? TreeInfo.finalizerPos(scope.tree, TreeInfo.PosKind.END_POS)
                    : TreeInfo.endPos(((JCSynchronized) scope.tree).body);
            code.statBegin(firstPos);
            code.markStatBegin();
            code.newTemp(false);
            code.op(); // store the exception
            genFinalizer(scope);
            code.resolvePending();
            code.statBegin(endPos);
            code.markStatBegin();
            code.op(); // load the exception
            code.emit(CodeModel.RETURN_OR_THROW, null, true);
            if (scope.cont != null) {
                code.resolve(scope.cont);
            }
        }
        code.resolve(exitChain);
        code.endScopes(limit);
    }

    /** javac: Gen.genCatch. */
    private void genCatch(JCCatch tree) {
        code.registerHandler(code.curCP());
        code.statBegin(tree.pos);
        code.markStatBegin();
        int limit = code.nextreg;
        int reg = newLocal(tree.param.sym);
        code.unitOp(); // store the exception
        code.setDefined(reg);
        code.statBegin(TreeInfo.firstStatPos(tree.body));
        genStat(tree.body);
        code.endScopes(limit);
        code.statBegin(TreeInfo.endPos(tree.body));
    }

    // ------------------------------------------------------------------ conditions

    /** javac: Gen.genCond. */
    private Cond genCond(JCExpression expr) {
        JCExpression tree = TreeInfo.skipParens(expr);
        if (tree.hasTag(JCTree.Tag.CONDEXPR)) {
            JCConditional ce = (JCConditional) tree;
            Cond c = genCond(ce.cond);
            if (c.isTrue()) {
                code.resolve(c.trueJumps);
                return genCond(ce.truepart);
            }
            if (c.isFalse()) {
                code.resolve(c.falseJumps);
                return genCond(ce.falsepart);
            }
            CodeModel.Chain secondJumps = jumpFalse(c);
            code.resolve(c.trueJumps);
            Cond first = genCond(ce.truepart);
            CodeModel.Chain falseJumps = jumpFalse(first);
            code.resolve(first.trueJumps);
            CodeModel.Chain trueJumps = code.branch(CodeModel.GOTO);
            code.resolve(secondJumps);
            Cond second = genCond(ce.falsepart);
            return new Cond(second.opcode, CodeModel.mergeChains(trueJumps, second.trueJumps),
                    CodeModel.mergeChains(falseJumps, second.falseJumps));
        }
        if (tree.hasTag(JCTree.Tag.LETEXPR) && ((LetExpr) tree).needsCond) {
            code.resolvePending();
            LetExpr let = (LetExpr) tree;
            int limit = code.nextreg;
            genStats(let.defs);
            Cond result = genCond(let.expr);
            code.endScopes(limit);
            return result;
        }
        return mkCond(genExpr(tree));
    }

    // ------------------------------------------------------------------ expressions

    /** javac: Gen.genExpr. Returns the item; code is emitted as javac does it. */
    private Item genExpr(JCExpression tree) {
        if (tree.type != null && tree.type.constValue() != null) {
            Item item = new Item(CONST);
            item.cond = tree.type.constValue() instanceof Number n
                    ? new Cond(n.intValue() != 0 ? OP_GOTO : OP_DONTGOTO, null, null) : null;
            return item;
        }
        switch (tree.getTag()) {
            case PARENS:
                return genExpr(((JCParens) tree).expr);
            case LITERAL:
                return new Item(CONST);
            case IDENT:
                return visitIdent((JCIdent) tree);
            case SELECT:
                return visitSelect((JCFieldAccess) tree);
            case APPLY:
                return visitApply((JCMethodInvocation) tree);
            case NEWCLASS: {
                JCNewClass nc = (JCNewClass) tree;
                code.unitOp(); // new
                code.op(); // dup
                for (JCExpression arg : nc.args) {
                    load(genExpr(arg));
                }
                MethodSymbol constructor = (MethodSymbol) nc.constructor;
                call(resolver.resolve((ClassSymbol) constructor.owner, constructor));
                return stackItem();
            }
            case NEWARRAY: {
                JCNewArray na = (JCNewArray) tree;
                if (na.elems != null) {
                    code.op(); // length
                    code.unitOp(); // newarray
                    for (JCExpression elem : na.elems) {
                        code.op(); // dup
                        code.op(); // index
                        load(genExpr(elem));
                        code.unitOp(); // store the element
                    }
                } else {
                    for (JCExpression dim : na.dims) {
                        load(genExpr(dim));
                    }
                    code.unitOp(); // newarray
                }
                return stackItem();
            }
            case ASSIGN: {
                JCAssign assign = (JCAssign) tree;
                Item l = genExpr(assign.lhs);
                load(genExpr(assign.rhs));
                if (l.kind == LOCAL) {
                    markWideningStore(assign.rhs, assign.lhs.type);
                }
                Item result = new Item(ASSIGN);
                result.lhs = l;
                return result;
            }
            case CONDEXPR: {
                JCConditional ce = (JCConditional) tree;
                CodeModel.Chain thenExit = null;
                code.statBegin(ce.cond.pos);
                Cond c = genCond(ce.cond);
                CodeModel.Chain elseChain = jumpFalse(c);
                if (!c.isFalse()) {
                    code.resolve(c.trueJumps);
                    code.statBegin(ce.truepart.pos);
                    load(genExpr(ce.truepart));
                    thenExit = code.branch(CodeModel.GOTO);
                }
                if (elseChain != null) {
                    code.resolve(elseChain);
                    code.statBegin(ce.falsepart.pos);
                    load(genExpr(ce.falsepart));
                }
                code.resolve(thenExit);
                return stackItem();
            }
            case LETEXPR: {
                LetExpr let = (LetExpr) tree;
                code.resolvePending();
                int limit = code.nextreg;
                genStats(let.defs);
                Item result = load(genExpr(let.expr));
                code.endScopes(limit);
                return result;
            }
            case SWITCH_EXPRESSION: {
                JCSwitchExpression sw = (JCSwitchExpression) tree;
                code.resolvePending();
                handleSwitch(tree, sw.selector, sw.cases);
                return stackItem();
            }
            case TYPECAST: {
                load(genExpr(((JCTypeCast) tree).expr));
                code.op();
                return stackItem();
            }
            case TYPETEST: {
                load(genExpr(((JCInstanceOf) tree).expr));
                code.op();
                return stackItem();
            }
            case INDEXED: {
                JCArrayAccess aa = (JCArrayAccess) tree;
                load(genExpr(aa.indexed));
                load(genExpr(aa.index));
                return new Item(MEMBER);
            }
            case NOT:
                return condItem(genCond(((JCUnary) tree).arg).negate());
            case AND: {
                JCBinary b = (JCBinary) tree;
                Cond lcond = genCond(b.lhs);
                if (!lcond.isFalse()) {
                    CodeModel.Chain falseJumps = jumpFalse(lcond);
                    code.resolve(lcond.trueJumps);
                    Cond rcond = genCond(b.rhs);
                    return condItem(new Cond(rcond.opcode, rcond.trueJumps, CodeModel.mergeChains(falseJumps, rcond.falseJumps)));
                }
                return condItem(lcond);
            }
            case OR: {
                JCBinary b = (JCBinary) tree;
                Cond lcond = genCond(b.lhs);
                if (!lcond.isTrue()) {
                    CodeModel.Chain trueJumps = jumpTrue(lcond);
                    code.resolve(lcond.falseJumps);
                    Cond rcond = genCond(b.rhs);
                    return condItem(new Cond(rcond.opcode, CodeModel.mergeChains(trueJumps, rcond.trueJumps), rcond.falseJumps));
                }
                return condItem(lcond);
            }
            case NULLCHK: {
                load(genExpr(((JCUnary) tree).arg));
                code.op(); // dup
                code.statBegin(tree.pos);
                call(REQUIRE_NON_NULL);
                code.op(); // pop
                return stackItem();
            }
            default:
                break;
        }
        if (tree instanceof JCUnary unary) {
            return visitUnary(unary);
        }
        if (tree instanceof JCAssignOp op) {
            if (op.operator != null && op.operator.opcode == ByteCodes.string_add) {
                Item l = genExpr(op.lhs);
                code.op(); // dup
                load(l);
                genStringConcat(tree, false);
                Item result = new Item(ASSIGN);
                result.lhs = l;
                return result;
            }
            Item l = genExpr(op.lhs);
            if (l.kind == LOCAL && op.lhs.type.hasTag(TypeTag.INT) && op.rhs.type.constValue() instanceof Number
                    && (op.hasTag(JCTree.Tag.PLUS_ASG) || op.hasTag(JCTree.Tag.MINUS_ASG))) {
                code.unitOp(); // iinc
                return l;
            }
            code.op(); // dup
            load(l);
            completeBinop(op.rhs, op.operator);
            Item result = new Item(ASSIGN);
            result.lhs = l;
            return result;
        }
        if (tree instanceof JCBinary binary) {
            if (binary.operator != null && binary.operator.opcode == ByteCodes.string_add) {
                genStringConcat(tree, true);
                return stackItem();
            }
            load(genExpr(binary.lhs));
            return completeBinop(binary.rhs, binary.operator);
        }
        code.op();
        return stackItem();
    }

    /** javac: Gen.completeBinop. Comparisons give a condition; other operators an instruction. */
    private Item completeBinop(JCExpression rhs, OperatorSymbol operator) {
        int opcode = operator == null ? 0 : operator.opcode;
        if (opcode >= ByteCodes.if_icmpeq && opcode <= ByteCodes.if_icmple
                && rhs.type.constValue() instanceof Number n && n.intValue() == 0) {
            opcode = opcode + (ByteCodes.ifeq - ByteCodes.if_icmpeq);
        } else if (opcode >= ByteCodes.if_acmpeq && opcode <= ByteCodes.if_acmpne && TreeInfo.isNull(rhs)) {
            opcode = opcode + (ByteCodes.if_acmp_null - ByteCodes.if_acmpeq);
        } else {
            load(genExpr(rhs));
            if (opcode >= (1 << ByteCodes.preShift)) {
                code.op(); // lcmp, fcmpl, dcmpl, ...
                opcode = opcode & 0xFF;
            }
        }
        if (opcode >= ByteCodes.ifeq && opcode <= ByteCodes.if_acmpne
                || opcode == ByteCodes.if_acmp_null || opcode == ByteCodes.if_acmp_nonnull) {
            return condItem(new Cond(OP_COND, null, null));
        }
        code.op();
        return stackItem();
    }

    private Item visitUnary(JCUnary tree) {
        switch (tree.getTag()) {
            case PREINC, PREDEC -> {
                Item od = genExpr(tree.arg);
                if (od.kind == LOCAL && tree.arg.type.hasTag(TypeTag.INT)) {
                    code.unitOp(); // iinc
                    return od;
                }
                code.op(); // dup
                load(od);
                code.op(); // const
                code.op(); // add
                Item result = new Item(ASSIGN);
                result.lhs = od;
                return result;
            }
            case POSTINC, POSTDEC -> {
                Item od = genExpr(tree.arg);
                if (od.kind == LOCAL && tree.arg.type.hasTag(TypeTag.INT)) {
                    load(od);
                    code.unitOp(); // iinc
                    return stackItem();
                }
                code.op(); // dup
                load(od);
                code.op(); // stash
                code.op(); // const
                code.op(); // add
                store(od);
                return stackItem();
            }
            default -> {
                load(genExpr(tree.arg));
                code.op();
                return stackItem();
            }
        }
    }

    private Item visitIdent(JCIdent tree) {
        Symbol sym = tree.sym;
        if (tree.name == names._this || tree.name == names._super) {
            Item item = new Item(LOCAL); // this or super, loaded on use
            item.reg = -1;
            return item;
        }
        if (sym == null) {
            return stackItem();
        }
        if (sym.kind == Kinds.Kind.VAR && (sym.owner.kind == Kinds.Kind.MTH || sym.owner.kind == Kinds.Kind.VAR)) {
            Item item = new Item(LOCAL);
            Integer reg = registers.get(sym);
            item.reg = reg == null ? -1 : reg;
            return item;
        }
        if (sym.kind == Kinds.Kind.TYP || sym.kind == Kinds.Kind.PCK) {
            return new Item(VOID);
        }
        if ((sym.flags() & Flags.STATIC) == 0) {
            code.op(); // load this
        }
        return new Item(MEMBER);
    }

    private Item visitSelect(JCFieldAccess tree) {
        Symbol sym = tree.sym;
        if (tree.name == names._class) {
            code.op();
            return stackItem();
        }
        Symbol ssym = TreeInfo.symbol(tree.selected);
        boolean selectSuper = ssym != null && (ssym.kind == Kinds.Kind.TYP || ssym.name == names._super);
        if (sym != null && (sym.kind == Kinds.Kind.TYP || sym.kind == Kinds.Kind.PCK)) {
            return new Item(VOID);
        }
        Item base = selectSuper ? new Item(LOCAL) : genExpr(tree.selected);
        if (sym != null && (sym.flags() & Flags.STATIC) != 0) {
            if (!selectSuper && (ssym == null || ssym.kind != Kinds.Kind.TYP)) {
                load(base);
                code.op(); // pop
            }
            return new Item(MEMBER);
        }
        load(base);
        if (sym == syms.lengthVar) {
            code.op();
            return stackItem();
        }
        return new Item(MEMBER);
    }

    /** javac: Gen.visitApply. */
    private Item visitApply(JCMethodInvocation tree) {
        Symbol s = TreeInfo.symbol(tree.meth);
        if (!(s instanceof MethodSymbol msym)) {
            for (JCExpression arg : tree.args) {
                load(genExpr(arg));
            }
            return stackItem();
        }
        ClassSymbol qualifier;
        boolean arrayQualifier = false;
        if (tree.meth instanceof JCIdent id) {
            if (id.name == names._this || id.name == names._super) {
                code.op(); // load this
                qualifier = msym.owner instanceof ClassSymbol c ? c : null;
            } else {
                if (!msym.isStatic() && !msym.isDynamic()) {
                    code.op(); // load this
                }
                qualifier = binaryQualifier(msym, currentClass.type);
            }
        } else if (tree.meth instanceof JCFieldAccess fa) {
            Symbol ssym = TreeInfo.symbol(fa.selected);
            boolean selectSuper = ssym != null && (ssym.kind == Kinds.Kind.TYP || ssym.name == names._super);
            Item base = selectSuper ? new Item(LOCAL) : genExpr(fa.selected);
            if (!msym.isDynamic()) {
                if (msym.isStatic()) {
                    if (!selectSuper && (ssym == null || ssym.kind != Kinds.Kind.TYP)) {
                        load(base);
                        code.op(); // pop
                    }
                } else {
                    load(base);
                }
            }
            Type site = types.erasure(fa.selected.type);
            if (site.hasTag(TypeTag.ARRAY) && msym.owner == syms.arrayClass) {
                arrayQualifier = true;
                qualifier = null;
            } else {
                qualifier = binaryQualifier(msym, site);
            }
        } else {
            genExpr(tree.meth);
            qualifier = msym.owner instanceof ClassSymbol c ? c : null;
        }
        for (JCExpression arg : tree.args) {
            load(genExpr(arg));
        }
        if (msym.isDynamic()) {
            call(invokeDynamicTarget((Symbol.DynamicMethodSymbol) msym));
        } else {
            code.statBegin(tree.pos);
            String target = resolver.resolve(arrayQualifier ? null : qualifier, msym);
            if (REMOVED_BY_LOMBOK.contains(target)) {
                code.op(); // Lombok replaces the call, the code that computes the arguments stays
            } else {
                call(target);
            }
        }
        return msym.getReturnType().hasTag(TypeTag.VOID) ? new Item(VOID) : stackItem();
    }

    private void call(String target) {
        lastCall = code.emit(CodeModel.CALL, target, true);
    }

    private CodeModel.Insn lastCall;

    /**
     * A call that returns a byte, short or char and is stored right away in a wider integer variable (no conversion
     * instruction in the bytecode): Soot's type assigner moves the call into a new statement without a line number.
     */
    private void markWideningStore(JCExpression value, Type variableType) {
        JCExpression v = TreeInfo.skipParens(value);
        if (!(v instanceof JCMethodInvocation) || lastCall == null || code.insns.isEmpty()
                || code.insns.get(code.insns.size() - 1) != lastCall) {
            return;
        }
        Type returned = v.type;
        boolean subInt = returned.hasTag(TypeTag.CHAR) || returned.hasTag(TypeTag.BYTE) || returned.hasTag(TypeTag.SHORT);
        boolean widened = variableType.hasTag(TypeTag.INT)
                || (variableType.hasTag(TypeTag.SHORT) && returned.hasTag(TypeTag.BYTE));
        if (subInt && widened) {
            lastCall.withoutLine = true;
        }
    }

    /**
     * Soot replaces an invokedynamic of the LambdaMetafactory by a call of the static method {@code bootstrap$} of a
     * class it creates ({@code Caller$implName__N}); other invokedynamic calls (for example string concatenation) keep
     * the dummy class {@code soot.dummy.InvokeDynamic}.
     */
    private String invokeDynamicTarget(Symbol.DynamicMethodSymbol dsym) {
        String subSignature = resolver.subSignature(dsym);
        Symbol bsm = dsym.bsm;
        if (bsm != null && bsm.owner != null
                && bsm.owner.getQualifiedName().contentEquals("java.lang.invoke.LambdaMetafactory")
                && bsm.name.contentEquals("metafactory")
                && dsym.staticArgs.length > 1 && dsym.staticArgs[1] instanceof Symbol.MethodHandleSymbol impl) {
            String implName = impl.baseSymbol().name.toString().replace('$', '_').replace("<", "").replace(">", "");
            String returnType = subSignature.substring(0, subSignature.indexOf(' '));
            String params = subSignature.substring(subSignature.indexOf('('));
            return resolver.className(currentClass) + "$" + implName + "__" + (++lambdaCounter) + ": " + returnType + " bootstrap$" + params;
        }
        return INVOKE_DYNAMIC + subSignature;
    }

    /** javac: Gen.binaryQualifier. The class that javac writes into the method reference of the bytecode. */
    private ClassSymbol binaryQualifier(MethodSymbol sym, Type site) {
        if (!(sym.owner instanceof ClassSymbol owner) || sym.owner == syms.arrayClass) {
            return null; // a method of an array (clone): Soot uses java.lang.Object
        }
        Type erased = types.erasure(site);
        if (erased.hasTag(TypeTag.ARRAY) || !(erased.tsym instanceof ClassSymbol siteClass)) {
            return owner;
        }
        if (sym.owner == siteClass || (sym.flags() & (Flags.STATIC | Flags.SYNTHETIC)) == (Flags.STATIC | Flags.SYNTHETIC)) {
            return owner;
        }
        if (sym.owner == syms.objectType.tsym) {
            return owner;
        }
        return siteClass;
    }

    /** javac: StringConcat.IndyConstants. One invokedynamic call with the non constant parts as arguments. */
    private void genStringConcat(JCTree tree, boolean generateFirstArg) {
        List<JCExpression> args = new ArrayList<>();
        collectConcatArgs(tree, args);
        StringBuilder sb = new StringBuilder("java.lang.String makeConcatWithConstants(");
        boolean first = true;
        boolean firstArg = true;
        for (JCExpression arg : args) {
            Object constValue = arg.type.constValue();
            if ("".equals(constValue)) {
                continue;
            }
            if (constValue == null && !arg.type.hasTag(TypeTag.BOT)) {
                if (!firstArg || generateFirstArg) {
                    load(genExpr(arg));
                }
                if (!first) {
                    sb.append(',');
                }
                // javac converts objects to strings right away (String.valueOf), so the order of side effects is kept
                if (!types.unboxedTypeOrType(arg.type).isPrimitive() && arg.type.tsym != syms.stringType.tsym) {
                    call(STRING_VALUE_OF);
                    sb.append("java.lang.String");
                } else {
                    sb.append(resolver.typeName(sharpestAccessible(arg.type)));
                }
                first = false;
            }
            firstArg = false;
        }
        sb.append(')');
        call(INVOKE_DYNAMIC + sb);
    }

    private void collectConcatArgs(JCTree tree, List<JCExpression> args) {
        JCTree t = TreeInfo.skipParens(tree);
        if (t instanceof JCBinary b && b.operator != null && b.operator.opcode == ByteCodes.string_add
                && t.type.constValue() == null) {
            collectConcatArgs(b.lhs, args);
            collectConcatArgs(b.rhs, args);
        } else if (t instanceof JCAssignOp op && op.operator != null && op.operator.opcode == ByteCodes.string_add) {
            collectConcatArgs(op.lhs, args);
            collectConcatArgs(op.rhs, args);
        } else {
            args.add((JCExpression) t);
        }
    }

    private Type sharpestAccessible(Type originalType) {
        if (originalType.hasTag(TypeTag.ARRAY)) {
            return types.makeArrayType(sharpestAccessible(types.elemtype(originalType)));
        }
        Type type = originalType;
        while (type.tsym != null && type.hasTag(TypeTag.CLASS) && !resolve.isAccessible(attrEnv, type.asElement())) {
            type = types.supertype(type);
        }
        return type;
    }

    // ------------------------------------------------------------------ annotations

    private List<String> annotationNames(com.sun.tools.javac.util.List<Attribute.Compound> attributes) {
        List<String> result = new ArrayList<>();
        for (Attribute.Compound a : attributes) {
            if (types.getRetention(a) != Attribute.RetentionPolicy.SOURCE) {
                result.add(((ClassSymbol) a.type.tsym).flatname.toString());
            }
        }
        return result;
    }

    private List<String> parameterAnnotationNames(MethodSymbol msym) {
        List<String> result = new ArrayList<>();
        if (msym.params == null) {
            return result;
        }
        for (VarSymbol p : msym.params) {
            result.addAll(annotationNames(p.getDeclarationAttributes()));
        }
        return result;
    }
}
