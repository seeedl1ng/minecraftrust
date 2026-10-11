package com.rustcraft.coremod;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import net.minecraft.launchwrapper.IClassTransformer;

/**
 * M3-B: native random block-tick selection. Authorities-tier transformer
 * (registered with the other authority passes — LiveWriterOrdering knows
 * this class).
 *
 * Two injections inside WorldServer.updateBlocks (func_147456_g / notch
 * j, ()V — anchor verified against BOTH the vanilla notch jar and the
 * Forge 2847 binpatched jar; the Forge patch does not touch this
 * region):
 *
 * 1. right after endStartSection("tickBlocks"), immediately before the
 *    vanilla `if (speed > 0)` guard:
 *        speed = TickRandomHook.onRandomTickBlocks(this, chunk, speed);
 *    The hook's RETURN VALUE is the displacement decision: 0 kills the
 *    vanilla loop on its own guard; the original speed declines
 *    (fail-closed with zero undo surgery). The chunk local slot and the
 *    speed slot are DERIVED at transform time from the surrounding
 *    pattern (iload N; ifle L; aload M; invokevirtual
 *    getBlockStorageArray), never hardcoded.
 *
 * 2. at the loop-join label L (also the skip target of the guard):
 *        TickRandomHook.noteVanillaDone(this);
 *    SHADOW's post-loop LCG comparison point.
 *
 * Anchor miss = refuse (fail closed, never partial). COMPUTE_FRAMES per
 * the dev-ON-3 rule.
 */
public final class TickRandomTransformer implements IClassTransformer {

    public static int transformCount;
    public static volatile String lastStatus = "NOT_ATTEMPTED";
    private static volatile boolean diagPrinted;

    private static final String TARGET = "net.minecraft.world.WorldServer";
    private static final String TARGET_OBF = "oo";
    private static final String HOOK = "com/rustcraft/bridge/TickRandomHook";

    private static final boolean ENABLED =
            !"OFF".equalsIgnoreCase(System.getProperty("rustcraft.randomTickMode", "OFF"));

    @Override
    public byte[] transform(String name, String transformedName, byte[] basicClass) {
        if (!ENABLED || basicClass == null) return basicClass;
        if (!TARGET.equals(transformedName) && !TARGET_OBF.equals(name)) return basicClass;
        try {
            ClassNode cn = new ClassNode();
            new ClassReader(basicClass).accept(cn, 0);
            int placed = 0;
            for (Object mo : cn.methods) {
                MethodNode mn = (MethodNode) mo;
                if (isUpdateBlocks(mn)) {
                    if (inject(mn)) placed++;
                }
            }
            if (placed != 1) {
                if (!diagPrinted) {
                    diagPrinted = true;
                    System.out.println("[RustCraft-RandomTick] ANCHOR_MISS placed=" + placed
                            + " (expected the tickBlocks section of updateBlocks)");
                }
                lastStatus = "ANCHOR_MISS placed=" + placed;
                return basicClass;
            }
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
            cn.accept(cw);
            transformCount++;
            lastStatus = "RANDOM_TICK_HOOKED";
            return cw.toByteArray();
        } catch (Throwable t) {
            lastStatus = "ERROR: " + t;
            return basicClass; // fail closed
        }
    }

    // func_147456_g (notch j) ()V
    private static boolean isUpdateBlocks(MethodNode mn) {
        boolean name = "j".equals(mn.name) || "func_147456_g".equals(mn.name)
                || "updateBlocks".equals(mn.name);
        return name && "()V".equals(mn.desc);
    }

    /** next REAL instruction, skipping labels/line-numbers/frames
     * (opcode -1) — the raw next() chain hits LineNumberNodes at source
     * line boundaries and the pattern checks fail (offline probe
     * ANCHOR_MISS on first attempt) */
    private static AbstractInsnNode nextReal(AbstractInsnNode n) {
        do {
            n = n.getNext();
        } while (n != null && n.getOpcode() == -1);
        return n;
    }

    private static void injectCall(InsnList il, AbstractInsnNode after, InsnList add) {
        il.insert(after, add);
    }

    /** both injections; true only when every anchor resolved */
    private static boolean inject(MethodNode mn) {
        // locate LDC "tickBlocks" and the endStartSection call after it
        AbstractInsnNode ldc = null;
        for (AbstractInsnNode i : mn.instructions.toArray()) {
            if (i instanceof LdcInsnNode
                    && "tickBlocks".equals(((LdcInsnNode) i).cst)) {
                ldc = i;
                break;
            }
        }
        if (ldc == null) return false;
        AbstractInsnNode endSection = nextReal(ldc);
        if (!(endSection instanceof MethodInsnNode)) return false;

        // the guard: iload N; ifle L  — speed slot + join label
        AbstractInsnNode iload = nextReal(endSection);
        if (!(iload instanceof VarInsnNode)
                || iload.getOpcode() != Opcodes.ILOAD) return false;
        int speedSlot = ((VarInsnNode) iload).var;
        AbstractInsnNode ifle = nextReal(iload);
        if (!(ifle instanceof JumpInsnNode)
                || ifle.getOpcode() != Opcodes.IFLE) return false;
        AbstractInsnNode joinLabel = ((JumpInsnNode) ifle).label;

        // the chunk local: aload M; invokevirtual getBlockStorageArray
        AbstractInsnNode aload = nextReal(ifle);
        if (!(aload instanceof VarInsnNode)
                || aload.getOpcode() != Opcodes.ALOAD) return false;
        int chunkSlot = ((VarInsnNode) aload).var;
        AbstractInsnNode storageCall = nextReal(aload);
        if (!(storageCall instanceof MethodInsnNode)) return false;

        // injection 1: speed = onRandomTickBlocks(this, chunk, speed)
        InsnList call = new InsnList();
        call.add(new VarInsnNode(Opcodes.ALOAD, 0));
        call.add(new VarInsnNode(Opcodes.ALOAD, chunkSlot));
        call.add(new VarInsnNode(Opcodes.ILOAD, speedSlot));
        call.add(new MethodInsnNode(Opcodes.INVOKESTATIC, HOOK, "onRandomTickBlocks",
                "(Ljava/lang/Object;Ljava/lang/Object;I)I", false));
        call.add(new VarInsnNode(Opcodes.ISTORE, speedSlot));
        injectCall(mn.instructions, endSection, call);

        // injection 2 (at the join label, runs for BOTH paths):
        // noteVanillaDone(this)
        InsnList note = new InsnList();
        note.add(new VarInsnNode(Opcodes.ALOAD, 0));
        note.add(new MethodInsnNode(Opcodes.INVOKESTATIC, HOOK, "noteVanillaDone",
                "(Ljava/lang/Object;)V", false));
        injectCall(mn.instructions, joinLabel, note);
        return true;
    }
}
