package com.rustcraft.bridge;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.atomic.AtomicLong;

/**
 * M3-B: native random block-tick selection and dispatch.
 *
 * OWNERSHIP CONTRACT (receipt M3-B):
 * - RUST OWNS, per chunk per tick inside WorldServer.updateBlocks'
 *   tickBlocks section: the section-eligibility decision (which
 *   ExtendedBlockStorage sections produce candidates, from observed
 *   needsRandomTick flags), the candidate sequence (sections x
 *   randomTickSpeed in vanilla order), the World.updateLCG advancement
 *   and position derivation (s = s*3 + 1013904223; r = s>>2;
 *   x = r&15; z = (r>>8)&15; y = (r>>16)&15 — int wrapping), and the
 *   dispatch order. The advanced LCG state is written back before any
 *   dispatch: the writers census (symbol index, all layers) shows only
 *   World.<init> and updateBlocks itself ever write field_73005_l on a
 *   dedicated server, so the chain stays coherent.
 * - JAVA KEEPS: chunk iteration order (the PlayerChunkMap iterator,
 *   upstream of the injection), the per-candidate block-state
 *   observation at vanilla's point (section-local get BEFORE the
 *   tickRandomly check), the getTickRandomly predicate, and
 *   Block.randomTick(world, pos, state, rand) execution — all
 *   vanilla+mod behavior (25 mod override classes in the runtime
 *   index). this.rand is never read or advanced by Rust (it only gates
 *   the weather branches upstream and rides the callback).
 * - DISPLACED JAVA PATH: the vanilla sections loop is disabled by the
 *   hook's RETURN VALUE — the transformer injects `speed =
 *   onRandomTickBlocks(this, chunk, speed)` right before the vanilla
 *   `if (speed > 0)` guard, so returning 0 kills the vanilla loop on
 *   its own guard. Fail-closed is literally "return the original
 *   speed": zero ASM surgery to undo, no restart, no re-entry. ONCE A
 *   CANDIDATE HAS BEEN DISPATCHED FOR A CHUNK the hook must return 0
 *   for that chunk even on failure — the vanilla loop must never
 *   re-dispatch a partially handled chunk (no double execution).
 *
 * SHADOW: isolated computation — the plan is computed from the same
 * inputs WITHOUT write-back or dispatch, vanilla runs, and a second
 * injection at the loop-join compares the post-loop LCG against the
 * plan's predicted chain end (draw-count + chain agreement per chunk;
 * position equality is pinned by the offline Java-int oracle vectors
 * in random_tick.rs, same inputs => same arithmetic).
 *
 * Failure semantics (rustcraft.randomFailAfterDispatch=N): once N
 * dispatches completed, the authority disables mid-plan; the current
 * chunk's undispatched candidates are dropped for this tick (the LCG
 * is already advanced for the FULL chunk — the chain sits exactly
 * where a completed chunk would leave it, so the next tick starts
 * coherent, no restart-with-advanced-state); completed callbacks never
 * repeat. Subsequent chunks/ticks run fully vanilla (hook identity
 * return).
 */
public final class TickRandomHook {

    public static final String MODE =
            System.getProperty("rustcraft.randomTickMode", "OFF");
    public static final boolean ENABLED = !"OFF".equals(MODE);
    public static final boolean SHADOW = "SHADOW".equals(MODE);
    /** negative-boot injection: fail once N randomTick callbacks have
     * dispatched through the native path (0 = off). */
    public static final int FAIL_AFTER_DISPATCH =
            Integer.getInteger("rustcraft.randomFailAfterDispatch", 0);
    /** max randomTickSpeed the native plan supports (buffer bound; the
     * default gamerule is 3 — larger values fail closed to vanilla). */
    private static final int MAX_SPEED = 64;

    public static final AtomicLong ENTRY = new AtomicLong();
    public static final AtomicLong PLANNED = new AtomicLong();
    public static final AtomicLong SECTIONS_ELIGIBLE = new AtomicLong();
    public static final AtomicLong DISPATCHED = new AtomicLong();
    public static final AtomicLong SKIPPED_NOT_TICKING = new AtomicLong();
    public static final AtomicLong MOD_DISPATCHED = new AtomicLong();
    public static final AtomicLong SHADOW_COMPARES = new AtomicLong();
    public static final AtomicLong SHADOW_LCG_MISMATCH = new AtomicLong();
    public static final AtomicLong ERRORS = new AtomicLong();
    public static final AtomicLong REFLECT_FAIL = new AtomicLong();
    public static volatile boolean DISABLED_BY_FAILURE = false;
    public static volatile String LAST_ERROR = "";
    /** bounded distinct mod block classes seen dispatching (identity
     * evidence; capped so the set cannot grow unbounded) */
    public static final java.util.Set<String> MOD_CLASSES_SEEN =
            java.util.Collections.synchronizedSet(
                    new java.util.LinkedHashSet<String>());

    // reflection, derived from the LIVE object graph (cross-loader rule)
    private static Field F_LCG;          // World.field_73005_l (int)
    private static Field F_RAND;         // World.field_73012_v
    private static Field F_INFO;         // World.field_72986_A
    private static Method M_WTIME;       // WorldInfo.func_82573_f ()J
    private static Field F_PROVIDER;     // World.field_73011_w
    private static Field F_CHUNK_X;      // Chunk.field_76635_g
    private static Field F_CHUNK_Z;      // Chunk.field_76647_h
    private static Method M_STORAGE;     // Chunk.func_76587_i ()[LEBS;
    private static Method M_EBS_NEEDS;   // EBS.func_76675_b ()Z
    private static Method M_EBS_GET;     // EBS.func_177485_a (III)State;
    private static Method M_EBS_YLOC;    // EBS.func_76662_d ()I
    private static Method M_STATE_BLOCK; // IBlockState.func_177230_c ()Block;
    private static Method M_TICK_RANDOMLY; // Block.func_149653_t ()Z
    private static Method M_RANDOM_TICK;   // Block.func_180645_a (W,P,S,R)V
    private static java.lang.reflect.Constructor<?> POS_CTOR; // BlockPos(III)
    private static volatile boolean reflectReady;

    private static final int CAP_INTS = 2 + 16 * MAX_SPEED * 4;
    private static final ThreadLocal<ByteBuffer> PLAN_TL = ThreadLocal.withInitial(() ->
            ByteBuffer.allocateDirect(4 * CAP_INTS).order(ByteOrder.LITTLE_ENDIAN));

    /** SHADOW pending compare: predicted chain end for the chunk whose
     * vanilla loop is about to run (single-threaded server tick). */
    private static volatile int shadowPredictedEnd;
    private static volatile boolean shadowPending;

    private TickRandomHook() { }

    private static native int randomPlan(int lcg, int speed, int sectionMask,
                                         long outAddr, int outCapInts);

    private static long addr(ByteBuffer b) {
        try {
            Method m = b.getClass().getMethod("address");
            m.setAccessible(true);
            return (Long) m.invoke(b);
        } catch (Throwable t) {
            ERRORS.incrementAndGet();
            LAST_ERROR = "addr: " + t; // RUNSCOPE-JUSTIFIED: recorded; 0 is refused natively (-4)
            return 0;
        }
    }

    private static void reflectFail(String member) {
        REFLECT_FAIL.incrementAndGet();
        LAST_ERROR = "reflect:" + member;
    }

    private static boolean initReflect(Object ws, Object chunk) {
        if (reflectReady) return true;
        try {
            Class<?> worldC = ws.getClass();
            while (worldC != null && !worldC.getName().endsWith(".World")) {
                worldC = worldC.getSuperclass();
            }
            if (worldC == null) { reflectFail("worldC"); return false; }
            F_LCG = fieldOnChain(ws.getClass(), "field_73005_l");
            if (F_LCG == null) { reflectFail("field_73005_l"); return false; }
            F_RAND = fieldOnChain(ws.getClass(), "field_73012_v");
            if (F_RAND == null) { reflectFail("field_73012_v"); return false; }
            F_INFO = fieldOnChain(ws.getClass(), "field_72986_A");
            if (F_INFO == null) { reflectFail("field_72986_A"); return false; }
            F_PROVIDER = fieldOnChain(ws.getClass(), "field_73011_w");
            if (F_PROVIDER == null) { reflectFail("field_73011_w"); return false; }
            Class<?> chunkC = chunk.getClass();
            F_CHUNK_X = fieldOnChain(chunkC, "field_76635_g");
            if (F_CHUNK_X == null) { reflectFail("field_76635_g"); return false; }
            F_CHUNK_Z = fieldOnChain(chunkC, "field_76647_h");
            if (F_CHUNK_Z == null) { reflectFail("field_76647_h"); return false; }
            M_STORAGE = methodOnChain(chunkC, "func_76587_i");
            if (M_STORAGE == null) { reflectFail("func_76587_i"); return false; }
            Object[] storage = (Object[]) M_STORAGE.invoke(chunk);
            Class<?> ebsC = null;
            for (Object s : storage) {
                if (s != null) { ebsC = s.getClass(); break; }
            }
            if (ebsC == null) { reflectFail("ebsC"); return false; }
            M_EBS_NEEDS = methodOnChain(ebsC, "func_76675_b");
            if (M_EBS_NEEDS == null) { reflectFail("func_76675_b"); return false; }
            M_EBS_GET = methodOnChain(ebsC, "func_177485_a", int.class, int.class, int.class);
            if (M_EBS_GET == null) { reflectFail("func_177485_a"); return false; }
            M_EBS_YLOC = methodOnChain(ebsC, "func_76662_d");
            if (M_EBS_YLOC == null) { reflectFail("func_76662_d"); return false; }
            // derive the state/block surface from any live state in this chunk
            Object state = null;
            for (Object s : storage) {
                if (s != null) { state = M_EBS_GET.invoke(s, 0, 0, 0); break; }
            }
            Class<?> stateIface = findIfaceWith(state.getClass(), "func_177230_c");
            if (stateIface == null) { reflectFail("IBlockState"); return false; }
            M_STATE_BLOCK = stateIface.getMethod("func_177230_c");
            Class<?> blockC = M_STATE_BLOCK.invoke(state).getClass();
            // declared-signature resolution from Block's own methods —
            // the FoamFix rule (declared types, never the live class)
            Method randomTick = null;
            for (Method m : blockC.getMethods()) {
                if ("func_180645_a".equals(m.getName()) && m.getParameterTypes().length == 4) {
                    randomTick = m;
                    break;
                }
            }
            if (randomTick == null) { reflectFail("func_180645_a"); return false; }
            M_RANDOM_TICK = randomTick;
            M_TICK_RANDOMLY = blockC.getMethod("func_149653_t");
            Class<?> posC = null;
            for (Class<?> param : M_RANDOM_TICK.getParameterTypes()) {
                for (Class<?> k = param; k != null; k = k.getSuperclass()) {
                    if (k.getName().endsWith(".BlockPos")) { posC = k; break; }
                }
                if (posC != null) break;
            }
            if (posC == null) { reflectFail("BlockPos"); return false; }
            POS_CTOR = posC.getConstructor(int.class, int.class, int.class);
            // accessible BEFORE first use — F_INFO.get() runs one line
            // down (protected members: the m3a-on13 trap, repeated here
            // as m3b-shadow1's all-calls IllegalAccessException)
            for (Field f : new Field[]{F_LCG, F_RAND, F_INFO, F_PROVIDER,
                    F_CHUNK_X, F_CHUNK_Z}) f.setAccessible(true);
            M_WTIME = F_INFO.get(ws).getClass().getMethod("func_82573_f");
            for (Method m : new Method[]{M_STORAGE, M_EBS_NEEDS, M_EBS_GET,
                    M_EBS_YLOC, M_STATE_BLOCK, M_RANDOM_TICK, M_TICK_RANDOMLY,
                    M_WTIME}) m.setAccessible(true);
            reflectReady = true;
            if (!initPrinted) {
                initPrinted = true;
                System.out.println("[RustCraft-RandomTick] reflect surface:"
                        + "\n  ebsClass=" + ebsC.getName()
                        + "\n  ebsGet=" + M_EBS_GET.toGenericString()
                        + "\n  ebsGetDeclaring=" + M_EBS_GET.getDeclaringClass().getName()
                        + "\n  randomTick=" + M_RANDOM_TICK.toGenericString()
                        + "\n  stateBlock=" + M_STATE_BLOCK.toGenericString());
            }
            return true;
        } catch (Throwable t) {
            ERRORS.incrementAndGet();
            LAST_ERROR = "initReflect: " + t;
            return false;
        }
    }

    /** first interface (walking superclasses and transitive interfaces)
     * declaring `method` */
    private static Class<?> findIfaceWith(Class<?> c, String method) {
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            for (Class<?> i : k.getInterfaces()) {
                try { i.getMethod(method); return i; }
                catch (NoSuchMethodException ignore) { }
                Class<?> t = findIfaceWith(i, method);
                if (t != null) return t;
            }
        }
        return null;
    }

    private static Field fieldOnChain(Class<?> c, String name) {
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            try { return k.getDeclaredField(name); }
            catch (NoSuchFieldException ignore) { }
        }
        return null;
    }

    private static Method methodOnChain(Class<?> c, String name, Class<?>... params) {
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            try { return k.getDeclaredMethod(name, params); }
            catch (NoSuchMethodException ignore) { }
        }
        return null;
    }

    private static long worldTime(Object ws) {
        try {
            return (Long) M_WTIME.invoke(F_INFO.get(ws));
        } catch (Throwable t) { return Long.MIN_VALUE; }
    }

    /**
     * The injected call: `speed = TickRandomHook.onRandomTickBlocks(this,
     * chunk, speed)` immediately before the vanilla `if (speed > 0)`
     * guard. Returning 0 displaces the vanilla loop; returning the
     * original speed declines (fail-closed).
     */
    public static int onRandomTickBlocks(Object ws, Object chunk, int speed) {
        ENTRY.incrementAndGet();
        if (!ENABLED || DISABLED_BY_FAILURE) return speed;
        if (speed <= 0) return speed;              // nothing to displace
        if (!initReflect(ws, chunk)) return speed; // fail closed
        try {
            if (speed > MAX_SPEED) { LAST_ERROR = "speed>MAX, vanilla"; return speed; }
            Object[] storage = (Object[]) M_STORAGE.invoke(chunk);
            int mask = 0;
            for (int i = 0; i < storage.length && i < 16; i++) {
                Object s = storage[i];
                if (s != null && (Boolean) M_EBS_NEEDS.invoke(s)) mask |= 1 << i;
            }
            if (mask == 0) return speed;           // no ticking sections: the
                                                   // vanilla loop would select
                                                   // nothing; let it run (its
                                                   // LCG must NOT advance for
                                                   // this chunk either —
                                                   // vanilla skips ineligible
                                                   // sections without drawing)
            int lcg = F_LCG.getInt(ws);
            ByteBuffer buf = PLAN_TL.get();
            buf.clear();
            int wrote = randomPlan(lcg, speed, mask, addr(buf), CAP_INTS);
            if (wrote < 0) {
                ERRORS.incrementAndGet();
                LAST_ERROR = "randomPlan rc=" + wrote;
                return speed;                      // fail closed, LCG untouched
            }
            int newLcg = buf.getInt(0);
            int count = buf.getInt(4);
            if (SHADOW) {
                // isolated: NO write-back, NO dispatch; vanilla loop runs
                // and the loop-join injection compares the chain end
                shadowPredictedEnd = newLcg;
                shadowPending = true;
                PLANNED.addAndGet(count);
                return speed;
            }
            // ON: commit Rust's chain advancement BEFORE dispatch (the
            // census shows no other writer can interleave)
            F_LCG.setInt(ws, newLcg);
            PLANNED.addAndGet(count);
            SECTIONS_ELIGIBLE.addAndGet(Integer.bitCount(mask));
            int chunkX = F_CHUNK_X.getInt(chunk);
            int chunkZ = F_CHUNK_Z.getInt(chunk);
            long tick = worldTime(ws);
            Object rand = F_RAND.get(ws);
            int dispatchedHere = 0;
            for (int base = 8; base < 8 + count * 16; base += 16) {
                // records are 4 ints (sec,x,y,z) = 16 BYTES each; the first
                // record starts at byte 8 after the [newLcg, count] header.
                // The original `base += 4` step aliased candidate records
                // onto each other (m3b-on1: mixed positions)
                int sec = buf.getInt(base);
                int x = buf.getInt(base + 4);   // record fields are 4 BYTES
                int y = buf.getInt(base + 8);   // apart — the +1/+2/+3 byte
                int z = buf.getInt(base + 12);  // offsets byte-lane-shifted
                                                 // every coordinate (m3b
                                                 // -on1..5: x=0x0E000000-class
                                                 // garbage into EBS.get)
                lastCandidate = "sec=" + sec + " x=" + x + " y=" + y
                        + " z=" + z + " count=" + count
                        + " speed=" + speed + " lcg0=" + lcg;
                // deliberate negative boundary: fail BEFORE this
                // candidate's observation/dispatch; remaining candidates
                // of this chunk are dropped for the tick (LCG already
                // advanced for the full chunk)
                if (FAIL_AFTER_DISPATCH > 0
                        && DISPATCHED.get() >= FAIL_AFTER_DISPATCH) {
                    fail("injected: randomFailAfterDispatch="
                            + FAIL_AFTER_DISPATCH + " (dispatched="
                            + DISPATCHED.get() + ")");
                    return 0; // candidates already dispatched this chunk
                }
                Object ebs = storage[sec];
                Object state = M_EBS_GET.invoke(ebs, x, y, z);
                Object block = M_STATE_BLOCK.invoke(state);
                boolean tickIt = (Boolean) M_TICK_RANDOMLY.invoke(block);
                if (tickIt) {
                    Object pos = POS_CTOR.newInstance(
                            chunkX * 16 + x,
                            (Integer) M_EBS_YLOC.invoke(ebs) + y,
                            chunkZ * 16 + z);
                    M_RANDOM_TICK.invoke(block, ws, pos, state, rand);
                    DISPATCHED.incrementAndGet();
                    dispatchedHere++;
                    String cn = block.getClass().getName();
                    if (!cn.startsWith("net.minecraft.")) {
                        MOD_DISPATCHED.incrementAndGet();
                        if (MOD_CLASSES_SEEN.size() < 32) MOD_CLASSES_SEEN.add(cn);
                    }
                } else {
                    SKIPPED_NOT_TICKING.incrementAndGet();
                }
            }
            return 0; // the vanilla loop is displaced for this chunk
        } catch (Throwable t) {
            ERRORS.incrementAndGet();
            StringBuilder why = new StringBuilder("onRandomTickBlocks: ")
                    .append("[candidate ").append(lastCandidate).append("] ").append(t);
            Throwable c = t.getCause();
            while (c != null) { // the InvocationTargetException cause IS the
                // defect (m3b-on1: outer type alone named nothing)
                why.append(" <- ").append(c);
                c = c.getCause();
            }
            fail(why.toString(), t);
            // if any candidate dispatched, the vanilla loop must not
            // re-run this chunk (double execution); we cannot tell from
            // here whether the throw was mid-dispatch, so the safe
            // answer is displacement — the next chunk/tick is vanilla
            // via DISABLED_BY_FAILURE
            return 0;
        }
    }

    /**
     * The second injection, at the tickBlocks loop-join (also the skip
     * target): SHADOW compares the post-loop LCG against the plan's
     * predicted chain end.
     */
    public static void noteVanillaDone(Object ws) {
        if (!SHADOW || !shadowPending || !reflectReady) return;
        try {
            shadowPending = false;
            int actual = F_LCG.getInt(ws);
            SHADOW_COMPARES.incrementAndGet();
            if (actual != shadowPredictedEnd) SHADOW_LCG_MISMATCH.incrementAndGet();
        } catch (Throwable t) {
            ERRORS.incrementAndGet();
            LAST_ERROR = "noteVanillaDone: " + t;
        }
    }

    private static void fail(String why) {
        fail(why, null);
    }

    private static void fail(String why, Throwable original) {
        DISABLED_BY_FAILURE = true;
        LAST_ERROR = why;
        if (!stackPrinted) {
            stackPrinted = true;
            Throwable t = original;
            while (t != null && t.getCause() != null && t.getCause() != t) {
                t = t.getCause();
            }
            System.out.println("[RustCraft-RandomTick] FIRST FAILURE "
                    + "(full stack): " + why);
            if (t != null) {
                for (StackTraceElement f : t.getStackTrace()) {
                    System.out.println("    at " + f);
                }
            }
            // capture the RUNTIME-TRANSFORMED bytes of the throwing chain —
            // static dumps disagreed with the live behavior (NEID patches
            // these classes per-launch)
            try {
                ClassLoader cl = TickRandomHook.class.getClassLoader();
                java.lang.reflect.Method gb = cl.getClass().getMethod(
                        "getClassBytes", String.class);
                gb.setAccessible(true);
                String[] caps = {
                        "net.minecraft.world.chunk.storage.ExtendedBlockStorage",
                        "net.minecraft.world.chunk.BlockStateContainer",
                        "net.minecraft.util.BitArray",
                        "net.minecraft.world.WorldServer",
                };
                for (String cn : caps) {
                    try {
                        byte[] bytes = (byte[]) gb.invoke(cl, cn);
                        if (bytes != null) {
                            java.io.File out = new java.io.File(
                                    "rustcraft-firstfail-"
                                    + cn.substring(cn.lastIndexOf('.') + 1)
                                    + ".class");
                            java.io.FileOutputStream fo =
                                    new java.io.FileOutputStream(out);
                            fo.write(bytes);
                            fo.close();
                            System.out.println("[RustCraft-RandomTick] captured "
                                    + out + " (" + bytes.length + " bytes)");
                        }
                    } catch (Throwable ignore) { }
                }
            } catch (Throwable ignore) { }
        }
    }
    private static volatile String lastCandidate = "";
    private static volatile boolean stackPrinted;
    private static volatile boolean initPrinted;
}
